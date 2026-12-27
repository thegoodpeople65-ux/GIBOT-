-- ============================================================
-- GIBOT — atomic posting, idempotency, accounting invariants,
--         void/reversing entries and read-only integrity checks
-- Project: svmeqbrlunxbecbjhuhe
-- Run in: Supabase Dashboard -> SQL Editor -> New query -> Run
-- Safe to run more than once (idempotent).
-- ============================================================
--
-- WHAT THIS ADDS
--   1. post_entry()      — ONE transaction that inserts the business row
--                          (transactions / creditors_debtors) AND its
--                          double-entry lines in books_of_entry. Either
--                          both land or neither does.
--   2. idempotency_key   — unique per business. A retry after a dropped
--                          connection returns the existing post instead
--                          of posting twice.
--   3. Invariants        — non-empty lines, balanced debits/credits,
--                          active accounts, open period — all checked
--                          inside the same transaction, server-side.
--   4. void_entry()      — corrects a posted mistake by inserting
--                          reversing lines (audit trail intact) and
--                          marking the record voided. Nothing is deleted.
--   5. check_integrity() — READ-ONLY anomaly report: unbalanced refs,
--                          single-line refs, orphaned refs, missing lines.
-- ============================================================

-- ------------------------------------------------------------
-- 1. Idempotency key columns + unique constraints
-- ------------------------------------------------------------
alter table public.transactions        add column if not exists idempotency_key text;
alter table public.creditors_debtors   add column if not exists idempotency_key text;
alter table public.transactions        add column if not exists voided_at timestamptz;
alter table public.transactions        add column if not exists void_reason text;
alter table public.creditors_debtors   add column if not exists voided_at timestamptz;
alter table public.creditors_debtors   add column if not exists void_reason text;

create unique index if not exists transactions_idem_uidx
  on public.transactions (business_id, idempotency_key)
  where idempotency_key is not null;

create unique index if not exists creditors_debtors_idem_uidx
  on public.creditors_debtors (business_id, idempotency_key)
  where idempotency_key is not null;

-- ------------------------------------------------------------
-- 2. Chart of accounts (active flag) — validated at write time
-- ------------------------------------------------------------
create table if not exists public.ledger_accounts (
  name       text primary key,
  active     boolean not null default true,
  created_at timestamptz not null default now()
);

insert into public.ledger_accounts (name) values
  ('Cash'), ('Bank'), ('Sales'), ('Sales returns'),
  ('Purchases'), ('Purchases returns'), ('Expenses'),
  ('Debtors'), ('Creditors'), ('Capital'), ('Drawings'),
  ('Stock and equipment')
on conflict (name) do nothing;

grant select on public.ledger_accounts to authenticated;
grant all on public.ledger_accounts to service_role;

-- ------------------------------------------------------------
-- 3. Accounting periods (open by default; a closed period blocks
--    posting into its date range)
-- ------------------------------------------------------------
create table if not exists public.accounting_periods (
  id           uuid primary key default gen_random_uuid(),
  business_id  uuid not null references public.business_profile(id) on delete cascade,
  period_start date not null,
  period_end   date not null,
  status       text not null default 'open' check (status in ('open','closed')),
  closed_at    timestamptz,
  created_at   timestamptz not null default now(),
  check (period_end >= period_start)
);

create index if not exists accounting_periods_biz_idx
  on public.accounting_periods (business_id, period_start, period_end);

grant select, insert, update, delete on public.accounting_periods to authenticated;
grant all on public.accounting_periods to service_role;

alter table public.accounting_periods enable row level security;

drop policy if exists "accounting_periods_members" on public.accounting_periods;
create policy "accounting_periods_members"
  on public.accounting_periods for all
  to authenticated
  using (public.is_business_member(business_id))
  with check (public.is_business_member(business_id));

create or replace function public.is_period_open(p_business_id uuid, p_date date)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select not exists (
    select 1 from public.accounting_periods p
    where p.business_id = p_business_id
      and p.status = 'closed'
      and p_date between p.period_start and p.period_end
  );
$$;

grant execute on function public.is_period_open(uuid, date) to authenticated;

-- ------------------------------------------------------------
-- 4. post_entry — the single atomic write boundary
--    p_table: 'transactions' | 'creditors_debtors'
--    p_row:   the business row (jsonb)
--    p_lines: array of books_of_entry lines (jsonb)
--    Returns jsonb: {status:'created'|'duplicate', id, lines}
-- ------------------------------------------------------------
create or replace function public.post_entry(
  p_business_id     uuid,
  p_idempotency_key text,
  p_table           text,
  p_row             jsonb,
  p_lines           jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_existing_id uuid;
  v_id          uuid;
  v_line        jsonb;
  v_dr          numeric := 0;
  v_cr          numeric := 0;
  v_count       int := 0;
  v_date        date;
  v_account     text;
  v_debit       numeric;
  v_credit      numeric;
  v_row         jsonb;
  v_uid         uuid := auth.uid();
begin
  if v_uid is null then
    raise exception 'Not signed in';
  end if;

  if not public.is_business_member(p_business_id) then
    raise exception 'Not a member of this business';
  end if;

  if p_table not in ('transactions','creditors_debtors') then
    raise exception 'Unsupported table %', p_table;
  end if;

  if p_idempotency_key is null or length(trim(p_idempotency_key)) = 0 then
    raise exception 'Idempotency key is required';
  end if;

  -- Idempotency: if this key was already committed, return the existing post.
  if p_table = 'transactions' then
    select id into v_existing_id from public.transactions
      where business_id = p_business_id and idempotency_key = p_idempotency_key;
  else
    select id into v_existing_id from public.creditors_debtors
      where business_id = p_business_id and idempotency_key = p_idempotency_key;
  end if;

  if v_existing_id is not null then
    return jsonb_build_object('status','duplicate','id',v_existing_id);
  end if;

  -- ---- Invariants: non-empty lines ----
  if p_lines is null or jsonb_typeof(p_lines) <> 'array' or jsonb_array_length(p_lines) = 0 then
    raise exception 'Entry must have at least one line';
  end if;

  -- ---- Invariants: each line valid, account active, balanced ----
  for v_line in select * from jsonb_array_elements(p_lines) loop
    v_count := v_count + 1;
    v_account := trim(coalesce(v_line->>'account', ''));
    if v_account = '' then
      raise exception 'Line % has no account', v_count;
    end if;
    if not exists (select 1 from public.ledger_accounts a where a.name = v_account and a.active) then
      raise exception 'Account "%" is not an active account', v_account;
    end if;
    v_debit  := coalesce((v_line->>'debit')::numeric, 0);
    v_credit := coalesce((v_line->>'credit')::numeric, 0);
    if v_debit < 0 or v_credit < 0 then
      raise exception 'Line % has a negative amount', v_count;
    end if;
    if v_debit > 0 and v_credit > 0 then
      raise exception 'Line % has both debit and credit', v_count;
    end if;
    if v_debit = 0 and v_credit = 0 then
      raise exception 'Line % has zero amount', v_count;
    end if;
    v_dr := v_dr + v_debit;
    v_cr := v_cr + v_credit;
  end loop;

  if round(v_dr, 2) <> round(v_cr, 2) then
    raise exception 'Entry is not balanced: debits % <> credits %', v_dr, v_cr;
  end if;
  if v_dr <= 0 then
    raise exception 'Entry amount must be greater than zero';
  end if;

  -- ---- Invariants: open period ----
  v_date := coalesce((p_row->>'date')::date, (p_row->>'entry_date')::date, current_date);
  if not public.is_period_open(p_business_id, v_date) then
    raise exception 'Accounting period for % is closed', v_date;
  end if;

  -- ---- Insert the business row ----
  v_row := p_row
    || jsonb_build_object(
         'business_id', p_business_id,
         'user_id', coalesce((p_row->>'user_id')::uuid, v_uid),
         'idempotency_key', p_idempotency_key
       );

  if p_table = 'transactions' then
    insert into public.transactions
      (id, user_id, date, type, amount, description, category, business_id, qty, idempotency_key)
    values
      (coalesce((v_row->>'id')::uuid, gen_random_uuid()),
       (v_row->>'user_id')::uuid,
       coalesce((v_row->>'date')::date, current_date),
       v_row->>'type',
       (v_row->>'amount')::numeric,
       v_row->>'description',
       v_row->>'category',
       p_business_id,
       coalesce((v_row->>'qty')::int, 1),
       p_idempotency_key)
    returning id into v_id;
  else
    insert into public.creditors_debtors
      (id, user_id, type, name, phone, amount, due_date, is_paid, business_id, idempotency_key)
    values
      (coalesce((v_row->>'id')::uuid, gen_random_uuid()),
       (v_row->>'user_id')::uuid,
       v_row->>'type',
       v_row->>'name',
       v_row->>'phone',
       (v_row->>'amount')::numeric,
       nullif(v_row->>'due_date','')::date,
       coalesce((v_row->>'is_paid')::boolean, false),
       p_business_id,
       p_idempotency_key)
    returning id into v_id;
  end if;

  -- ---- Insert the double-entry lines (same transaction) ----
  for v_line in select * from jsonb_array_elements(p_lines) loop
    insert into public.books_of_entry
      (id, user_id, book_type, entry_date, details, debit, credit, business_id)
    values
      (coalesce((v_line->>'id')::uuid, gen_random_uuid()),
       v_uid,
       coalesce(v_line->>'book_type','general_journal'),
       coalesce((v_line->>'entry_date')::date, v_date),
       v_line->>'details',
       coalesce((v_line->>'debit')::numeric, 0),
       coalesce((v_line->>'credit')::numeric, 0),
       p_business_id);
  end loop;

  return jsonb_build_object('status','created','id',v_id,'lines',v_count);
end;
$$;

grant execute on function public.post_entry(uuid, text, text, jsonb, jsonb) to authenticated;

-- ------------------------------------------------------------
-- 5. mark_debt_paid — atomic: pay lines + is_paid flag
-- ------------------------------------------------------------
create or replace function public.mark_debt_paid(
  p_business_id     uuid,
  p_debt_id         uuid,
  p_idempotency_key text,
  p_lines           jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_debt public.creditors_debtors;
  v_line jsonb;
  v_dr numeric := 0;
  v_cr numeric := 0;
  v_account text;
  v_debit numeric;
  v_credit numeric;
  v_uid uuid := auth.uid();
begin
  if v_uid is null then raise exception 'Not signed in'; end if;
  if not public.is_business_member(p_business_id) then
    raise exception 'Not a member of this business';
  end if;

  select * into v_debt from public.creditors_debtors
    where id = p_debt_id and business_id = p_business_id for update;
  if not found then raise exception 'Debt not found'; end if;

  if v_debt.is_paid then
    return jsonb_build_object('status','duplicate','id',v_debt.id);
  end if;

  if p_lines is null or jsonb_typeof(p_lines) <> 'array' or jsonb_array_length(p_lines) = 0 then
    raise exception 'Payment must have at least one line';
  end if;

  for v_line in select * from jsonb_array_elements(p_lines) loop
    v_account := trim(coalesce(v_line->>'account',''));
    if not exists (select 1 from public.ledger_accounts a where a.name = v_account and a.active) then
      raise exception 'Account "%" is not an active account', v_account;
    end if;
    v_debit := coalesce((v_line->>'debit')::numeric,0);
    v_credit := coalesce((v_line->>'credit')::numeric,0);
    if v_debit < 0 or v_credit < 0 or (v_debit > 0 and v_credit > 0) or (v_debit = 0 and v_credit = 0) then
      raise exception 'Invalid line amount';
    end if;
    v_dr := v_dr + v_debit; v_cr := v_cr + v_credit;
  end loop;
  if round(v_dr,2) <> round(v_cr,2) or v_dr <= 0 then
    raise exception 'Payment is not balanced';
  end if;

  for v_line in select * from jsonb_array_elements(p_lines) loop
    insert into public.books_of_entry
      (id, user_id, book_type, entry_date, details, debit, credit, business_id)
    values
      (coalesce((v_line->>'id')::uuid, gen_random_uuid()),
       v_uid,
       coalesce(v_line->>'book_type','cash_book'),
       coalesce((v_line->>'entry_date')::date, current_date),
       v_line->>'details',
       coalesce((v_line->>'debit')::numeric,0),
       coalesce((v_line->>'credit')::numeric,0),
       p_business_id);
  end loop;

  update public.creditors_debtors
     set is_paid = true, paid_at = now()
   where id = p_debt_id;

  return jsonb_build_object('status','created','id',p_debt_id);
end;
$$;

grant execute on function public.mark_debt_paid(uuid, uuid, text, jsonb) to authenticated;

-- ------------------------------------------------------------
-- 6. void_entry — reverse a posted entry (audit trail intact)
--    Inserts reversing lines with ref 'void:<ref>' and marks the
--    record voided. Never deletes anything.
-- ------------------------------------------------------------
create or replace function public.void_entry(
  p_business_id uuid,
  p_ref         text,
  p_reason      text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_line   public.books_of_entry;
  v_count  int := 0;
  v_uid    uuid := auth.uid();
  v_kind   text;
  v_id     uuid;
  v_void_ref text := 'void:' || p_ref;
begin
  if v_uid is null then raise exception 'Not signed in'; end if;
  if not public.is_business_member(p_business_id) then
    raise exception 'Not a member of this business';
  end if;

  if exists (select 1 from public.books_of_entry
              where business_id = p_business_id
                and details like '% | ' || v_void_ref) then
    return jsonb_build_object('status','duplicate','ref',v_void_ref);
  end if;

  for v_line in
    select * from public.books_of_entry
     where business_id = p_business_id
       and details like '% | ' || p_ref
  loop
    v_count := v_count + 1;
    insert into public.books_of_entry
      (id, user_id, book_type, entry_date, details, debit, credit, business_id)
    values
      (gen_random_uuid(), v_uid, v_line.book_type, current_date,
       split_part(v_line.details, ' | ', 1) || ' | VOID: ' || coalesce(p_reason,'reversal') || ' | ' || v_void_ref,
       v_line.credit, v_line.debit, p_business_id);
  end loop;

  if v_count = 0 then
    raise exception 'No lines found for %', p_ref;
  end if;

  v_kind := split_part(p_ref, ':', 1);
  v_id := nullif(split_part(p_ref, ':', 2), '')::uuid;

  if v_kind = 'tx' and v_id is not null then
    update public.transactions set voided_at = now(), void_reason = p_reason
      where id = v_id and business_id = p_business_id;
  elsif v_kind = 'debt' and v_id is not null then
    update public.creditors_debtors set voided_at = now(), void_reason = p_reason
      where id = v_id and business_id = p_business_id;
  end if;

  return jsonb_build_object('status','voided','ref',p_ref,'reversed_lines',v_count);
end;
$$;

grant execute on function public.void_entry(uuid, text, text) to authenticated;

-- ------------------------------------------------------------
-- 7. check_integrity — READ-ONLY anomaly report
--    Returns jsonb array of {ref, problem, lines}
-- ------------------------------------------------------------
create or replace function public.check_integrity(p_business_id uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  v_out jsonb := '[]'::jsonb;
  r record;
begin
  if not public.is_business_member(p_business_id) then
    raise exception 'Not a member of this business';
  end if;

  -- Unbalanced refs (debits <> credits)
  for r in
    select split_part(details, ' | ', -1) as ref,
           sum(debit) as dr, sum(credit) as cr, count(*) as n
      from public.books_of_entry
     where business_id = p_business_id
     group by 1
    having round(sum(debit),2) <> round(sum(credit),2)
  loop
    v_out := v_out || jsonb_build_object(
      'ref', r.ref, 'problem', 'Unbalanced entry',
      'detail', format('debits %s <> credits %s', r.dr, r.cr));
  end loop;

  -- Single-line refs (one side missing)
  for r in
    select split_part(details, ' | ', -1) as ref, count(*) as n
      from public.books_of_entry
     where business_id = p_business_id
     group by 1
    having count(*) = 1
  loop
    v_out := v_out || jsonb_build_object(
      'ref', r.ref, 'problem', 'Single-entry omission: one side is missing');
  end loop;

  -- Orphaned refs: tx:/debt:/pay: lines with no matching record
  for r in
    select distinct split_part(details, ' | ', -1) as ref
      from public.books_of_entry
     where business_id = p_business_id
       and split_part(details, ' | ', -1) ~ '^(tx|debt|pay):'
  loop
    if split_part(r.ref, ':', 1) = 'tx'
       and not exists (select 1 from public.transactions t
                        where t.id = nullif(split_part(r.ref, ':', 2),'')::uuid
                          and t.business_id = p_business_id) then
      v_out := v_out || jsonb_build_object('ref', r.ref, 'problem', 'Orphaned entry: transaction record missing');
    elsif split_part(r.ref, ':', 1) in ('debt','pay')
       and not exists (select 1 from public.creditors_debtors d
                        where d.id = nullif(split_part(r.ref, ':', 2),'')::uuid
                          and d.business_id = p_business_id) then
      v_out := v_out || jsonb_build_object('ref', r.ref, 'problem', 'Orphaned entry: debt record missing');
    end if;
  end loop;

  -- Missing lines: records with no books_of_entry lines
  for r in
    select t.id from public.transactions t
     where t.business_id = p_business_id
       and t.voided_at is null
       and not exists (select 1 from public.books_of_entry b
                        where b.business_id = p_business_id
                          and b.details like '% | tx:' || t.id)
  loop
    v_out := v_out || jsonb_build_object('ref','tx:'||r.id,'problem','Missing from the books');
  end loop;

  for r in
    select d.id from public.creditors_debtors d
     where d.business_id = p_business_id
       and d.voided_at is null
       and not exists (select 1 from public.books_of_entry b
                        where b.business_id = p_business_id
                          and b.details like '% | debt:' || d.id)
  loop
    v_out := v_out || jsonb_build_object('ref','debt:'||r.id,'problem','Missing from the books');
  end loop;

  return v_out;
end;
$$;

grant execute on function public.check_integrity(uuid) to authenticated;

-- ------------------------------------------------------------
-- 8. Verification queries (run after the above)
-- ------------------------------------------------------------
-- select proname from pg_proc where proname in
--   ('post_entry','mark_debt_paid','void_entry','check_integrity','is_period_open');
-- select indexname from pg_indexes where indexname like '%idem%';
-- select * from public.ledger_accounts order by name;
