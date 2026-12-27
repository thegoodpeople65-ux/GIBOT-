-- ============================================================
-- GIBOT — Supabase schema fix + paid plan approval flow
-- Project: svmeqbrlunxbecbjhuhe
-- Run in: Supabase Dashboard -> SQL Editor -> New query -> Run
-- Safe to run more than once (idempotent).
-- ============================================================
--
-- APPROVAL MODEL
--   * A business owner submits a payment proof (reference code) for a
--     plan. The row is always created with status = 'pending'.
--   * Only an app admin (listed in public.app_admins) can approve or
--     reject it, through the approve_plan_payment() RPC.
--   * The business's plan is changed ONLY inside that RPC, after the
--     admin approves. A trigger on business_profile blocks any other
--     attempt (including the owner editing their own row) to change
--     the plan to a paid tier.
--   * The owner can still downgrade to 'free' at any time.
-- ============================================================

-- ------------------------------------------------------------
-- 1. plan_payments table (payment proofs + review fields)
-- ------------------------------------------------------------
create table if not exists public.plan_payments (
  id             uuid primary key default gen_random_uuid(),
  business_id    uuid not null references public.business_profile(id) on delete cascade,
  user_id        uuid not null default auth.uid(),
  plan_key       text not null,
  amount_label   text,
  payment_phone  text,
  reference_code text not null,
  status         text not null default 'pending'
                 check (status in ('pending','approved','rejected')),
  created_at     timestamptz not null default now()
);

-- Review columns (added for the approval flow)
alter table public.plan_payments add column if not exists reviewed_by  uuid;
alter table public.plan_payments add column if not exists reviewed_at  timestamptz;
alter table public.plan_payments add column if not exists review_note  text;
alter table public.plan_payments add column if not exists payment_method text;

create index if not exists plan_payments_business_id_idx
  on public.plan_payments (business_id, created_at desc);
create index if not exists plan_payments_status_idx
  on public.plan_payments (status, created_at desc);

grant select, insert, update, delete on public.plan_payments to authenticated;
grant all on public.plan_payments to service_role;

-- ------------------------------------------------------------
-- 2. app_admins — who is allowed to approve payments
-- ------------------------------------------------------------
create table if not exists public.app_admins (
  email      text primary key,
  created_at timestamptz not null default now()
);

insert into public.app_admins (email)
values ('thegoodpeople65@gmail.com')
on conflict (email) do nothing;

grant select on public.app_admins to authenticated;
grant all on public.app_admins to service_role;

alter table public.app_admins enable row level security;

drop policy if exists "app_admins_select_self" on public.app_admins;
create policy "app_admins_select_self"
  on public.app_admins for select
  to authenticated
  using (lower(email) = lower(coalesce(auth.jwt() ->> 'email', '')));

-- No insert/update/delete policies: only the service role / SQL editor
-- can change the admin list.

create or replace function public.is_app_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select
    coalesce(auth.role(), '') = 'service_role'
    or exists (
      select 1 from public.app_admins a
      where lower(a.email) = lower(coalesce(auth.jwt() ->> 'email', ''))
    );
$$;

grant execute on function public.is_app_admin() to authenticated;

-- ------------------------------------------------------------
-- 3. plan_payments RLS
--    - members can read their business's proofs
--    - owner can insert a proof, but it is forced to 'pending'
--    - NO client update/delete: only admins (via RPC) can review
-- ------------------------------------------------------------
alter table public.plan_payments enable row level security;

drop policy if exists "plan_payments_select_members" on public.plan_payments;
create policy "plan_payments_select_members"
  on public.plan_payments for select
  to authenticated
  using (public.is_business_member(business_id) or public.is_app_admin());

drop policy if exists "plan_payments_insert_owner" on public.plan_payments;
create policy "plan_payments_insert_owner"
  on public.plan_payments for insert
  to authenticated
  with check (
    public.is_business_owner(business_id)
    and user_id = auth.uid()
    and status = 'pending'
    and reviewed_by is null
    and reviewed_at is null
  );

-- Remove the old owner-update/delete policies: a business owner must
-- never be able to approve their own payment.
drop policy if exists "plan_payments_update_owner" on public.plan_payments;
drop policy if exists "plan_payments_delete_owner" on public.plan_payments;

drop policy if exists "plan_payments_admin_update" on public.plan_payments;
create policy "plan_payments_admin_update"
  on public.plan_payments for update
  to authenticated
  using (public.is_app_admin())
  with check (public.is_app_admin());

drop policy if exists "plan_payments_admin_delete" on public.plan_payments;
create policy "plan_payments_admin_delete"
  on public.plan_payments for delete
  to authenticated
  using (public.is_app_admin());

-- Force new proofs to be pending regardless of what the client sends.
create or replace function public.plan_payments_force_pending()
returns trigger
language plpgsql
as $$
begin
  if tg_op = 'INSERT' then
    new.status := 'pending';
    new.reviewed_by := null;
    new.reviewed_at := null;
    new.review_note := null;
  end if;
  return new;
end;
$$;

drop trigger if exists plan_payments_force_pending_trg on public.plan_payments;
create trigger plan_payments_force_pending_trg
  before insert on public.plan_payments
  for each row execute function public.plan_payments_force_pending();

-- ------------------------------------------------------------
-- 4. Guard: business_profile.plan can only change to a paid tier
--    through the approval RPC (or by an app admin).
--    Downgrade to 'free' is always allowed.
-- ------------------------------------------------------------
create or replace function public.guard_business_plan()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if new.plan is distinct from old.plan then
    if new.plan = 'free' then
      return new;
    end if;
    if current_setting('gibot.plan_approval', true) = 'on' then
      return new;
    end if;
    if public.is_app_admin() then
      return new;
    end if;
    raise exception 'Plan changes require an approved payment';
  end if;
  return new;
end;
$$;

drop trigger if exists guard_business_plan_trg on public.business_profile;
create trigger guard_business_plan_trg
  before update on public.business_profile
  for each row execute function public.guard_business_plan();

-- ------------------------------------------------------------
-- 5. approve_plan_payment — the only way a plan gets activated
--    p_decision: 'approved' or 'rejected'
-- ------------------------------------------------------------
create or replace function public.approve_plan_payment(
  p_payment_id uuid,
  p_decision   text,
  p_note       text default null
)
returns public.plan_payments
language plpgsql
security definer
set search_path = public
as $$
declare
  pay public.plan_payments;
  biz public.business_profile;
begin
  if not public.is_app_admin() then
    raise exception 'Only an app admin can review payments';
  end if;

  if p_decision not in ('approved','rejected') then
    raise exception 'Decision must be approved or rejected';
  end if;

  select * into pay from public.plan_payments
    where id = p_payment_id for update;
  if not found then
    raise exception 'Payment not found';
  end if;

  if pay.status <> 'pending' then
    raise exception 'Payment has already been reviewed (%)', pay.status;
  end if;

  update public.plan_payments
     set status = p_decision,
         reviewed_by = auth.uid(),
         reviewed_at = now(),
         review_note = p_note
   where id = p_payment_id
   returning * into pay;

  if p_decision = 'approved' then
    -- Allow the guarded plan change for this transaction only.
    perform set_config('gibot.plan_approval', 'on', true);

    update public.business_profile
       set plan = pay.plan_key
     where id = pay.business_id
     returning * into biz;

    -- Keep the per-user plan table in sync (used by the AI function).
    insert into public.user_plans (user_id, email, plan, updated_at)
    select pay.user_id,
           coalesce((select email from public.business_members
                      where business_id = pay.business_id
                        and user_id = pay.user_id limit 1), ''),
           pay.plan_key,
           now()
    on conflict (user_id) do update
      set plan = excluded.plan,
          updated_at = now();

    perform set_config('gibot.plan_approval', 'off', true);
  end if;

  return pay;
end;
$$;

grant execute on function public.approve_plan_payment(uuid, text, text) to authenticated;

-- ------------------------------------------------------------
-- 6. stock_history: make the daily snapshot upsert reliable.
-- ------------------------------------------------------------
create unique index if not exists stock_history_business_date_uidx
  on public.stock_history (business_id, snapshot_date);

-- ------------------------------------------------------------
-- 7. Verification queries (run after the above)
-- ------------------------------------------------------------
-- select table_name from information_schema.tables
--   where table_schema='public' and table_name in ('plan_payments','app_admins');
-- select policyname, cmd from pg_policies
--   where schemaname='public' and tablename='plan_payments';
-- select * from public.app_admins;

-- ------------------------------------------------------------
-- 8. Sign-up profile fields: country, phone prefix, phone
--    (currency already exists on business_profile)
-- ------------------------------------------------------------
alter table public.business_profile add column if not exists country      text;
alter table public.business_profile add column if not exists phone_prefix text;
alter table public.business_profile add column if not exists phone        text;

-- Keep currency as an ISO 4217 code (e.g. ZMW, USD, GBP).
-- Existing rows that stored a symbol or blank are normalised to ZMW.
update public.business_profile
   set currency = 'ZMW'
 where currency is null or length(trim(currency)) = 0 or length(trim(currency)) > 3;

-- Verification:
-- select column_name from information_schema.columns
--   where table_schema='public' and table_name='business_profile'
--     and column_name in ('currency','country','phone_prefix','phone');

-- Keep user_plans.plan in sync with the app's plan keys (free/starter/growth/pro).
alter table public.user_plans drop constraint if exists user_plans_plan_check;
alter table public.user_plans add constraint user_plans_plan_check
  check (plan in ('free','starter','growth','pro'));
