-- Installation complète de Dictées GLD sur une base Supabase neuve
-- (dans l’ordre : schema.sql, passage_niveau.sql, remediation.sql, seconde_chance.sql, niveau0.sql, dictees.sql, tolerance_lexicale.sql, voix.sql)
-- À exécuter une seule fois, dans l’éditeur SQL de Supabase.

-- ===== schema.sql =====
-- Dictées GLD : schéma de la base Supabase
-- Les tables vivent dans le schéma privé "app" (non exposé par l'API).
-- Le navigateur n'appelle que les fonctions du schéma "public", qui vérifient un jeton de session.

create extension if not exists pgcrypto with schema extensions;
create schema if not exists app;
revoke all on schema app from public, anon, authenticated;

create table if not exists app.accounts(
  id text primary key,
  role text not null check (role in ('eleve','enseignant')),
  pwd_hash text,
  level int not null default 1 check (level between 0 and 6),
  failed int not null default 0,
  locked_until timestamptz
);
create table if not exists app.sessions(
  token uuid primary key default gen_random_uuid(),
  account_id text not null references app.accounts(id) on delete cascade,
  expires_at timestamptz not null
);
create table if not exists app.dictations(
  id uuid primary key default gen_random_uuid(),
  level int not null check (level between 0 and 6),
  title text not null check (length(title) between 1 and 120),
  body text not null check (length(body) between 1 and 2000),
  hints text[] not null default '{}',
  created_at timestamptz not null default now()
);
create table if not exists app.results(
  id uuid primary key default gen_random_uuid(),
  account_id text not null references app.accounts(id) on delete cascade,
  dictation_id uuid references app.dictations(id) on delete set null,
  dictation_title text not null,
  created_at timestamptz not null default now(),
  score int not null check (score between 0 and 100),
  err int not null check (err >= 0),
  cats jsonb not null default '{}',
  miss text[] not null default '{}',
  ex jsonb not null default '[]'
);
create index if not exists results_account on app.results(account_id, created_at);
alter table app.accounts enable row level security;
alter table app.sessions enable row level security;
alter table app.dictations enable row level security;
alter table app.results enable row level security;

-- 31 élèves + l'enseignant (sans mot de passe au départ)
insert into app.accounts(id, role)
  select 'eleveGLD' || lpad(n::text, 2, '0'), 'eleve' from generate_series(1, 31) n
  on conflict do nothing;
insert into app.accounts(id, role) values ('enseignant', 'enseignant') on conflict do nothing;

-- Vérifie le jeton et renvoie l'identifiant du compte
create or replace function app.who(tok uuid, need text default null) returns text
language plpgsql security definer set search_path = app, pg_temp as $$
declare a text; r text;
begin
  select s.account_id, c.role into a, r from app.sessions s join app.accounts c on c.id = s.account_id
   where s.token = tok and s.expires_at > now();
  if a is null then raise exception 'session_invalide' using errcode = '28000'; end if;
  if need is not null and r <> need then raise exception 'acces_refuse' using errcode = '42501'; end if;
  return a;
end $$;

create or replace function public.needs_setup() returns boolean
language sql security definer set search_path = app, pg_temp as $$
  select pwd_hash is null from app.accounts where id = 'enseignant'
$$;

create or replace function public.teacher_setup(pwd text) returns jsonb
language plpgsql security definer set search_path = app, extensions, pg_temp as $$
declare t uuid;
begin
  if length(coalesce(pwd, '')) < 8 then raise exception 'mot_de_passe_trop_court'; end if;
  update app.accounts set pwd_hash = crypt(pwd, gen_salt('bf'))
   where id = 'enseignant' and pwd_hash is null;
  if not found then raise exception 'deja_configure'; end if;
  insert into app.sessions(account_id, expires_at) values ('enseignant', now() + interval '30 days') returning token into t;
  return jsonb_build_object('token', t, 'id', 'enseignant', 'role', 'enseignant');
end $$;

create or replace function public.login(uid text, pwd text) returns jsonb
language plpgsql security definer set search_path = app, extensions, pg_temp as $$
declare a app.accounts; t uuid;
begin
  select * into a from app.accounts where id = uid;
  if a.id is null or a.pwd_hash is null then
    perform pg_sleep(0.5);
    return jsonb_build_object('error', 'inconnu');
  end if;
  if a.locked_until is not null and a.locked_until > now() then
    return jsonb_build_object('error', 'bloque');
  end if;
  if a.pwd_hash <> crypt(pwd, a.pwd_hash) then
    update app.accounts set failed = case when failed >= 9 then 0 else failed + 1 end,
      locked_until = case when failed >= 9 then now() + interval '5 minutes' else locked_until end
     where id = a.id;
    perform pg_sleep(0.5);
    return jsonb_build_object('error', 'mot_de_passe');
  end if;
  update app.accounts set failed = 0, locked_until = null where id = a.id;
  delete from app.sessions where expires_at < now();
  insert into app.sessions(account_id, expires_at)
    values (a.id, now() + case when a.role = 'enseignant' then interval '30 days' else interval '12 hours' end)
    returning token into t;
  return jsonb_build_object('token', t, 'id', a.id, 'role', a.role);
end $$;

create or replace function public.logout(tok uuid) returns void
language sql security definer set search_path = app, pg_temp as $$
  delete from app.sessions where token = tok
$$;

create or replace function public.student_home(tok uuid) returns jsonb
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve'); lv int;
begin
  select level into lv from app.accounts where id = me;
  return jsonb_build_object(
    'id', me, 'level', lv,
    'dictations', coalesce((select jsonb_agg(jsonb_build_object('id', id, 't', title, 'x', body, 'h', hints) order by created_at)
                   from app.dictations where level = lv), '[]'),
    'results', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'd', dictation_id, 'score', score, 'date', created_at) order by created_at)
                   from app.results where account_id = me), '[]'));
end $$;

create or replace function public.submit_result(tok uuid, did uuid, score int, err int, cats jsonb, miss text[]) returns uuid
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve'); t text; rid uuid;
begin
  select title into t from app.dictations where id = did;
  if t is null then raise exception 'dictee_inconnue'; end if;
  insert into app.results(account_id, dictation_id, dictation_title, score, err, cats, miss)
    values (me, did, t, greatest(0, least(100, score)), greatest(0, err), coalesce(cats, '{}'), coalesce(miss[1:60], '{}'))
    returning id into rid;
  return rid;
end $$;

create or replace function public.save_exercise(tok uuid, rid uuid, cat text, ok int, total int) returns void
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve');
begin
  if total not between 1 and 10 or ok not between 0 and total then raise exception 'valeurs_invalides'; end if;
  update app.results
     set ex = (select coalesce(jsonb_agg(e), '[]') from jsonb_array_elements(ex) e where e->>'cat' <> cat)
              || jsonb_build_array(jsonb_build_object('cat', left(cat, 20), 'ok', ok, 'total', total))
   where id = rid and account_id = me;
end $$;

create or replace function public.teacher_data(tok uuid) returns jsonb
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  return jsonb_build_object(
    'accounts', (select jsonb_agg(jsonb_build_object('id', id, 'level', level, 'pwd', pwd_hash is not null) order by id)
                 from app.accounts where role = 'eleve'),
    'dictations', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'lv', level, 't', title, 'x', body, 'h', hints) order by level, created_at)
                 from app.dictations), '[]'),
    'results', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'a', account_id, 'd', dictation_id, 't', dictation_title,
                 'date', created_at, 'score', score, 'err', err, 'cats', cats, 'miss', miss, 'ex', ex) order by created_at)
                 from app.results), '[]'));
end $$;

create or replace function public.set_level(tok uuid, uid text, lv int) returns void
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  update app.accounts set level = lv where id = uid and role = 'eleve';
end $$;

-- pwds : {"eleveGLD01": "mesange7", ...} ; une valeur vide est ignorée
create or replace function public.set_passwords(tok uuid, pwds jsonb) returns int
language plpgsql security definer set search_path = app, extensions, pg_temp as $$
declare k text; v text; n int := 0;
begin
  perform app.who(tok, 'enseignant');
  for k, v in select * from jsonb_each_text(pwds) loop
    v := btrim(v);
    if v = '' then continue; end if;
    if k = 'enseignant' and length(v) < 8 then raise exception 'mot_de_passe_trop_court'; end if;
    update app.accounts set pwd_hash = crypt(v, gen_salt('bf')), failed = 0, locked_until = null where id = k;
    if found then n := n + 1; delete from app.sessions where account_id = k and token <> tok; end if;
  end loop;
  return n;
end $$;

create or replace function public.add_dictation(tok uuid, lv int, title text, body text, hints text[]) returns uuid
language plpgsql security definer set search_path = app, pg_temp as $$
declare i uuid;
begin
  perform app.who(tok, 'enseignant');
  insert into app.dictations(level, title, body, hints) values (lv, btrim(title), btrim(body), coalesce(hints, '{}')) returning id into i;
  return i;
end $$;

create or replace function public.delete_dictation(tok uuid, did uuid) returns void
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  delete from app.dictations where id = did;
end $$;

-- Seules les fonctions ci-dessus sont appelables depuis le navigateur
revoke execute on all functions in schema app from public, anon, authenticated;
do $$ declare f text; begin
  foreach f in array array['needs_setup()','teacher_setup(text)','login(text,text)','logout(uuid)','student_home(uuid)',
    'submit_result(uuid,uuid,int,int,jsonb,text[])','save_exercise(uuid,uuid,text,int,int)','teacher_data(uuid)',
    'set_level(uuid,text,int)','set_passwords(uuid,jsonb)','add_dictation(uuid,int,text,text,text[])','delete_dictation(uuid,uuid)'] loop
    execute format('revoke execute on function public.%s from public, authenticated', f);
    execute format('grant execute on function public.%s to anon', f);
  end loop;
end $$;

-- Passage automatique de niveau (5 dictées sans faute) : voir supabase/passage_niveau.sql, puis remediation.sql, puis seconde_chance.sql, puis niveau0.sql, à exécuter dans cet ordre après ce fichier.
-- Dictées de départ : voir supabase/dictees.sql (68 dictées par niveau, niveaux 0 à 6)


-- ===== passage_niveau.sql =====
-- Passage automatique : 5 dictées différentes réussies sans erreur au niveau actuel
alter table app.accounts add column if not exists level_since timestamptz not null default now();

create or replace function app.perfect_count(me text) returns int
language sql stable security definer set search_path = app, pg_temp as $$
  select count(distinct r.dictation_id)::int
    from app.results r join app.dictations d on d.id = r.dictation_id join app.accounts a on a.id = r.account_id
   where r.account_id = me and r.err = 0 and d.level = a.level and r.created_at >= a.level_since
$$;
revoke all on function app.perfect_count(text) from public, anon, authenticated;

create or replace function public.submit_result(tok uuid, did uuid, score int, err int, cats jsonb, miss text[]) returns uuid
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve'); t text; rid uuid;
begin
  select title into t from app.dictations where id = did;
  if t is null then raise exception 'dictee_inconnue'; end if;
  insert into app.results(account_id, dictation_id, dictation_title, score, err, cats, miss)
    values (me, did, t, greatest(0, least(100, score)), greatest(0, err), coalesce(cats, '{}'), coalesce(miss[1:60], '{}'))
    returning id into rid;
  if err = 0 and app.perfect_count(me) >= 5 then
    update app.accounts set level = level + 1, level_since = now() where id = me and level < 6;
  end if;
  return rid;
end $$;

create or replace function public.set_level(tok uuid, uid text, lv int) returns void
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  update app.accounts set level = lv, level_since = now() where id = uid and role = 'eleve' and level <> lv;
end $$;

create or replace function public.student_home(tok uuid) returns jsonb
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve'); lv int;
begin
  select level into lv from app.accounts where id = me;
  return jsonb_build_object(
    'id', me, 'level', lv, 'perfect', app.perfect_count(me), 'goal', 5,
    'dictations', coalesce((select jsonb_agg(jsonb_build_object('id', id, 't', title, 'x', body, 'h', hints) order by created_at)
                   from app.dictations where level = lv), '[]'),
    'results', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'd', dictation_id, 'score', score, 'date', created_at) order by created_at)
                   from app.results where account_id = me), '[]'));
end $$;

create or replace function public.teacher_data(tok uuid) returns jsonb
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  return jsonb_build_object(
    'accounts', (select jsonb_agg(jsonb_build_object('id', id, 'level', level, 'pwd', pwd_hash is not null, 'perfect', app.perfect_count(id)) order by id)
                 from app.accounts where role = 'eleve'),
    'dictations', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'lv', level, 't', title, 'x', body, 'h', hints) order by level, created_at)
                 from app.dictations), '[]'),
    'results', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'a', account_id, 'd', dictation_id, 't', dictation_title,
                 'date', created_at, 'score', score, 'err', err, 'cats', cats, 'miss', miss, 'ex', ex) order by created_at)
                 from app.results), '[]'));
end $$;


-- ===== remediation.sql =====
-- Remédiation obligatoire : la réponse de l'élève est gardée pour pouvoir reprendre l'exercice
alter table app.results add column if not exists ans text;

drop function if exists public.submit_result(uuid, uuid, int, int, jsonb, text[]);
create or replace function public.submit_result(tok uuid, did uuid, score int, err int, cats jsonb, miss text[], ans text default null) returns uuid
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve'); t text; rid uuid;
begin
  select title into t from app.dictations where id = did;
  if t is null then raise exception 'dictee_inconnue'; end if;
  -- Une dictée ne se fait qu'une seule fois
  if exists (select 1 from app.results where account_id = me and dictation_id = did) then raise exception 'deja_faite'; end if;
  insert into app.results(account_id, dictation_id, dictation_title, score, err, cats, miss, ans)
    values (me, did, t, greatest(0, least(100, score)), greatest(0, err), coalesce(cats, '{}'), coalesce(miss[1:60], '{}'), left(ans, 3000))
    returning id into rid;
  if err = 0 and app.perfect_count(me) >= 5 then
    update app.accounts set level = level + 1, level_since = now() where id = me and level < 6;
  end if;
  return rid;
end $$;
revoke execute on function public.submit_result(uuid, uuid, int, int, jsonb, text[], text) from public, authenticated;
grant execute on function public.submit_result(uuid, uuid, int, int, jsonb, text[], text) to anon;

-- Chaque essai est compté ; on garde le dernier score de l'exercice
create or replace function public.save_exercise(tok uuid, rid uuid, cat text, ok int, total int) returns void
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve'); n int;
begin
  if total not between 1 and 10 or ok not between 0 and total then raise exception 'valeurs_invalides'; end if;
  select coalesce(max((e->>'tries')::int), 0) into n from app.results r, jsonb_array_elements(r.ex) e
   where r.id = rid and r.account_id = me and e->>'cat' = cat;
  update app.results
     set ex = (select coalesce(jsonb_agg(e), '[]') from jsonb_array_elements(ex) e where e->>'cat' <> cat)
              || jsonb_build_array(jsonb_build_object('cat', left(cat, 20), 'ok', ok, 'total', total, 'tries', n + 1))
   where id = rid and account_id = me;
end $$;

create or replace function public.student_home(tok uuid) returns jsonb
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve'); lv int;
begin
  select level into lv from app.accounts where id = me;
  return jsonb_build_object(
    'id', me, 'level', lv, 'perfect', app.perfect_count(me), 'goal', 5,
    'dictations', coalesce((select jsonb_agg(jsonb_build_object('id', id, 't', title, 'x', body, 'h', hints) order by created_at)
                   from app.dictations where level = lv), '[]'),
    'results', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'd', dictation_id, 'score', score, 'date', created_at,
                   'err', err, 'ex', ex, 'ans', ans) order by created_at)
                   from app.results where account_id = me), '[]'));
end $$;


-- ===== seconde_chance.sql =====
-- Seconde chance : l'enseignant fait refaire à un élève, dans l'ordre, les dictées de son niveau où il avait fait des erreurs
alter table app.accounts add column if not exists second_since timestamptz;

-- Dictées concernées : dernière tentative avant l'activation avec au moins une erreur, au niveau actuel
create or replace function app.second_list(me text, since timestamptz)
returns table(did uuid, first_at timestamptz, redone boolean)
language sql stable security definer set search_path = app, pg_temp as $$
  with acc as (select level from app.accounts where id = me),
  lastr as (
    select distinct on (r.dictation_id) r.dictation_id, r.err
      from app.results r
     where r.account_id = me and r.created_at < since and r.dictation_id is not null
     order by r.dictation_id, r.created_at desc),
  firsts as (select dictation_id, min(created_at) f from app.results where account_id = me group by 1)
  select l.dictation_id, f.f,
         exists (select 1 from app.results r2 where r2.account_id = me and r2.dictation_id = l.dictation_id and r2.created_at >= since)
    from lastr l join firsts f using (dictation_id) join app.dictations d on d.id = l.dictation_id, acc
   where l.err > 0 and d.level = acc.level
   order by f.f
$$;
revoke all on function app.second_list(text, timestamptz) from public, anon, authenticated;

create or replace function public.set_second_chance(tok uuid, uid text, on_ boolean) returns int
language plpgsql security definer set search_path = app, pg_temp as $$
declare n int;
begin
  perform app.who(tok, 'enseignant');
  if not on_ then update app.accounts set second_since = null where id = uid and role = 'eleve'; return 0; end if;
  select count(*) into n from app.second_list(uid, now());
  if n = 0 then raise exception 'rien_a_refaire'; end if;
  update app.accounts set second_since = now() where id = uid and role = 'eleve';
  return n;
end $$;
revoke execute on function public.set_second_chance(uuid, text, boolean) from public, authenticated;
grant execute on function public.set_second_chance(uuid, text, boolean) to anon;

create or replace function public.submit_result(tok uuid, did uuid, score int, err int, cats jsonb, miss text[], ans text default null) returns uuid
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve'); t text; rid uuid; since timestamptz;
begin
  select title into t from app.dictations where id = did;
  if t is null then raise exception 'dictee_inconnue'; end if;
  select second_since into since from app.accounts where id = me;
  -- Une dictée ne se fait qu'une seule fois, sauf pendant une seconde chance
  if exists (select 1 from app.results where account_id = me and dictation_id = did)
     and not exists (select 1 from app.second_list(me, since) s where s.did = submit_result.did and not s.redone) then
    raise exception 'deja_faite';
  end if;
  insert into app.results(account_id, dictation_id, dictation_title, score, err, cats, miss, ans)
    values (me, did, t, greatest(0, least(100, score)), greatest(0, err), coalesce(cats, '{}'), coalesce(miss[1:60], '{}'), left(ans, 3000))
    returning id into rid;
  if since is not null and not exists (select 1 from app.second_list(me, since) s where not s.redone) then
    update app.accounts set second_since = null where id = me;
  end if;
  if err = 0 and app.perfect_count(me) >= 5 then
    update app.accounts set level = level + 1, level_since = now(), second_since = null where id = me and level < 6;
  end if;
  return rid;
end $$;

create or replace function public.student_home(tok uuid) returns jsonb
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve'); lv int; since timestamptz;
begin
  select level, second_since into lv, since from app.accounts where id = me;
  return jsonb_build_object(
    'id', me, 'level', lv, 'perfect', app.perfect_count(me), 'goal', 5,
    'second', case when since is null then null else
       (select coalesce(jsonb_agg(jsonb_build_object('d', s.did, 'done', s.redone) order by s.first_at), '[]') from app.second_list(me, since) s) end,
    'dictations', coalesce((select jsonb_agg(jsonb_build_object('id', id, 't', title, 'x', body, 'h', hints) order by created_at)
                   from app.dictations where level = lv), '[]'),
    'results', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'd', dictation_id, 'score', score, 'date', created_at,
                   'err', err, 'ex', ex, 'ans', ans) order by created_at)
                   from app.results where account_id = me), '[]'));
end $$;

create or replace function public.teacher_data(tok uuid) returns jsonb
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  return jsonb_build_object(
    'accounts', (select jsonb_agg(jsonb_build_object('id', a.id, 'level', a.level, 'pwd', a.pwd_hash is not null, 'perfect', app.perfect_count(a.id),
                   'second', case when a.second_since is null then null else
                     (select jsonb_build_object('n', count(*), 'done', count(*) filter (where s.redone)) from app.second_list(a.id, a.second_since) s) end) order by a.id)
                 from app.accounts a where a.role = 'eleve'),
    'dictations', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'lv', level, 't', title, 'x', body, 'h', hints) order by level, created_at)
                 from app.dictations), '[]'),
    'results', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'a', account_id, 'd', dictation_id, 't', dictation_title,
                 'date', created_at, 'score', score, 'err', err, 'cats', cats, 'miss', miss, 'ex', ex) order by created_at)
                 from app.results), '[]'));
end $$;

-- Seules les dictées réussies du premier coup comptent pour le passage de niveau (pas celles de la seconde chance)
create or replace function app.perfect_count(me text) returns int
language sql stable security definer set search_path = app, pg_temp as $$
  select count(distinct r.dictation_id)::int
    from app.results r join app.dictations d on d.id = r.dictation_id join app.accounts a on a.id = r.account_id
   where r.account_id = me and r.err = 0 and d.level = a.level and r.created_at >= a.level_since
     and not exists (select 1 from app.results r0
                      where r0.account_id = me and r0.dictation_id = r.dictation_id and r0.created_at < r.created_at)
$$;
revoke all on function app.perfect_count(text) from public, anon, authenticated;

-- Seconde chance pour toute la classe : chaque élève qui a des dictées ratées à son niveau (et pas déjà de seconde chance en cours)
create or replace function public.set_second_chance_all(tok uuid) returns int
language plpgsql security definer set search_path = app, pg_temp as $$
declare n int;
begin
  perform app.who(tok, 'enseignant');
  update app.accounts a set second_since = now()
   where a.role = 'eleve' and a.second_since is null
     and exists (select 1 from app.second_list(a.id, now()));
  get diagnostics n = row_count;
  return n;
end $$;
revoke execute on function public.set_second_chance_all(uuid) from public, authenticated;
grant execute on function public.set_second_chance_all(uuid) to anon;


-- ===== niveau0.sql =====
-- Niveau 0 : un seul groupe nominal, mots très simples (68 dictées, mêmes thèmes)
begin;
do $$ declare c record; begin
  for c in select conrelid::regclass t, conname from pg_constraint where contype='c' and conrelid in ('app.accounts'::regclass,'app.dictations'::regclass) and pg_get_constraintdef(oid) like '%level%' loop
    execute format('alter table %s drop constraint %I', c.t, c.conname);
  end loop;
end $$;
alter table app.accounts add constraint accounts_level_check check (level between 0 and 6);
alter table app.dictations add constraint dictations_level_check check (level between 0 and 6);
insert into app.dictations(level,title,body,hints,created_at)
select 0, d.title, v.body, '{}', d.created_at from (values ('Histoire : les Gaulois','un petit village'),('Histoire : Alésia','un mur'),('Histoire : la Gaule romaine','une route'),('Histoire : Clovis','un roi'),('Histoire : Charlemagne','une école'),('Histoire : les châteaux forts','une tour'),('Histoire : les chevaliers','un cheval'),('Histoire : les cathédrales','une porte'),('Histoire : Jeanne d’Arc','un mouton'),('Histoire : la Renaissance','une robe'),('Géographie : les fleuves','un bateau'),('Géographie : les montagnes','la neige'),('Géographie : le littoral','la plage'),('Géographie : Paris','le métro'),('Géographie : la ville','une rue'),('Géographie : la campagne','une vache'),('Géographie : les transports','un train'),('Géographie : l’outre-mer','une île'),('Sciences : les états de l’eau','la glace'),('Sciences : le cycle de l’eau','la pluie'),('Sciences : le système solaire','une planète'),('Sciences : la Lune','la lune'),('Sciences : le corps humain','la tête'),('Sciences : l’alimentation','une pomme'),('Sciences : les plantes','une graine'),('Sciences : les chaînes alimentaires','un lapin'),('Sciences : la faune de la forêt','une biche'),('Sciences : les arbres','un arbre'),('Sciences : la classification des animaux','un animal'),('Sciences : la naissance des animaux','un poussin'),('Sciences : les abeilles et les fleurs','le miel'),('Sciences : la mare, un milieu de vie','la mare'),('Sciences : les animaux en hiver','un ours'),('Sciences : le cerveau','une idée'),('Sciences : les cinq sens','la main'),('Sciences : grandir','un bébé'),('Sciences : le sommeil','un lit'),('Sciences : les robots et la programmation','un robot'),('Peintres : Léonard de Vinci','un dessin'),('Peintres : Claude Monet','une fleur'),('Peintres : Vincent Van Gogh','un tournesol'),('Peintres : Pablo Picasso','une forme'),('Peintres : Henri Matisse','le papier'),('Arts : la grotte de Lascaux','une grotte'),('Peintres : Paul Cézanne','la montagne'),('Arts : le musée du Louvre','un musée'),('Compositeurs : Mozart','le piano'),('Compositeurs : Vivaldi','un violon'),('Compositeurs : Beethoven','la musique'),('Compositeurs : Bach','une note'),('Compositeurs : Saint-Saëns','un lion'),('Compositeurs : Prokofiev','un loup'),('Compositeurs : Debussy','la mer'),('Musique : l’orchestre','une flûte'),('Littérature : La Fontaine','une fable'),('Littérature : Charles Perrault','une fée'),('Littérature : Jules Verne','un voyage'),('Littérature : la bibliothèque','un livre'),('EMC : les symboles de la République','un drapeau'),('Sport : les Jeux olympiques','un sport'),('EMC : le recyclage','un carton'),('EMC : les droits de l’enfant','un enfant'),('EMC : la laïcité','la loi'),('EMC : l’égalité filles-garçons','une fille'),('EMC : le harcèlement','un ami'),('EMC : les élections','un vote'),('Sport : le handisport','une course'),('Sport : le Tour de France','un vélo')) v(title,body)
join app.dictations d on d.level=1 and d.title=v.title;
commit;

-- Changer le niveau d'un élève (0 à 6) remet à zéro son compteur de passage et arrête une seconde chance en cours
create or replace function public.set_level(tok uuid, uid text, lv int) returns void
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  if lv not between 0 and 6 then raise exception 'valeurs_invalides'; end if;
  update app.accounts set level = lv, level_since = now(), second_since = null where id = uid and role = 'eleve' and level <> lv;
end $$;

-- Niveau 0 : choisi par l'enseignant, l'élève y reste tant qu'il n'est pas retiré (pas de passage automatique vers le niveau 1)
alter table app.accounts add column if not exists level0_from int;

create or replace function public.set_level(tok uuid, uid text, lv int) returns void
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  if lv not between 0 and 6 then raise exception 'valeurs_invalides'; end if;
  update app.accounts
     set level0_from = case when lv = 0 then coalesce(level0_from, level) else null end,
         level = lv, level_since = now(), second_since = null
   where id = uid and role = 'eleve' and level <> lv;
end $$;

create or replace function public.submit_result(tok uuid, did uuid, score int, err int, cats jsonb, miss text[], ans text default null) returns uuid
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve'); t text; rid uuid; since timestamptz;
begin
  select title into t from app.dictations where id = did;
  if t is null then raise exception 'dictee_inconnue'; end if;
  select second_since into since from app.accounts where id = me;
  -- Une dictée ne se fait qu'une seule fois, sauf pendant une seconde chance
  if exists (select 1 from app.results where account_id = me and dictation_id = did)
     and not exists (select 1 from app.second_list(me, since) s where s.did = submit_result.did and not s.redone) then
    raise exception 'deja_faite';
  end if;
  insert into app.results(account_id, dictation_id, dictation_title, score, err, cats, miss, ans)
    values (me, did, t, greatest(0, least(100, score)), greatest(0, err), coalesce(cats, '{}'), coalesce(miss[1:60], '{}'), left(ans, 3000))
    returning id into rid;
  if since is not null and not exists (select 1 from app.second_list(me, since) s where not s.redone) then
    update app.accounts set second_since = null where id = me;
  end if;
  if err = 0 and app.perfect_count(me) >= 5 then
    update app.accounts set level = level + 1, level_since = now(), second_since = null where id = me and level between 1 and 5; -- le niveau 0 est choisi par l'enseignant : pas de passage automatique
  end if;
  return rid;
end $$;


create or replace function public.teacher_data(tok uuid) returns jsonb
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  return jsonb_build_object(
    'accounts', (select jsonb_agg(jsonb_build_object('id', a.id, 'level', a.level, 'pwd', a.pwd_hash is not null, 'perfect', app.perfect_count(a.id), 'prev', a.level0_from,
                   'second', case when a.second_since is null then null else
                     (select jsonb_build_object('n', count(*), 'done', count(*) filter (where s.redone)) from app.second_list(a.id, a.second_since) s) end) order by a.id)
                 from app.accounts a where a.role = 'eleve'),
    'dictations', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'lv', level, 't', title, 'x', body, 'h', hints) order by level, created_at)
                 from app.dictations), '[]'),
    'results', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'a', account_id, 'd', dictation_id, 't', dictation_title,
                 'date', created_at, 'score', score, 'err', err, 'cats', cats, 'miss', miss, 'ex', ex) order by created_at)
                 from app.results), '[]'));
end $$;


-- ===== dictees.sql =====
-- 476 dictées (68 par niveau, niveaux 0 à 6) sur les thèmes du CM1
-- Niveau 0 : un groupe nominal simple · 1 : 5 groupes nominaux · 2 : une phrase de 6-7 mots · 3 : une phrase · 4 : deux phrases · 5 et 6 : trois phrases
-- Attention : ce fichier remplace toutes les dictées (à n'utiliser que pour une base neuve)
begin;
delete from app.dictations;
insert into app.dictations(level, title, body, hints, created_at) values
 (0,E'Histoire : les Gaulois',E'un petit village','{}'::text[],timestamptz '2026-01-01' + interval '0 seconds'),
 (0,E'Histoire : Alésia',E'un mur','{}'::text[],timestamptz '2026-01-01' + interval '1 seconds'),
 (0,E'Histoire : la Gaule romaine',E'une route','{}'::text[],timestamptz '2026-01-01' + interval '2 seconds'),
 (0,E'Histoire : Clovis',E'un roi','{}'::text[],timestamptz '2026-01-01' + interval '3 seconds'),
 (0,E'Histoire : Charlemagne',E'une école','{}'::text[],timestamptz '2026-01-01' + interval '4 seconds'),
 (0,E'Histoire : les châteaux forts',E'une tour','{}'::text[],timestamptz '2026-01-01' + interval '5 seconds'),
 (0,E'Histoire : les chevaliers',E'un cheval','{}'::text[],timestamptz '2026-01-01' + interval '6 seconds'),
 (0,E'Histoire : les cathédrales',E'une porte','{}'::text[],timestamptz '2026-01-01' + interval '7 seconds'),
 (0,E'Histoire : Jeanne d’Arc',E'un mouton','{}'::text[],timestamptz '2026-01-01' + interval '8 seconds'),
 (0,E'Histoire : la Renaissance',E'une robe','{}'::text[],timestamptz '2026-01-01' + interval '9 seconds'),
 (0,E'Géographie : les fleuves',E'un bateau','{}'::text[],timestamptz '2026-01-01' + interval '10 seconds'),
 (0,E'Géographie : les montagnes',E'la neige','{}'::text[],timestamptz '2026-01-01' + interval '11 seconds'),
 (0,E'Géographie : le littoral',E'la plage','{}'::text[],timestamptz '2026-01-01' + interval '12 seconds'),
 (0,E'Géographie : Paris',E'le métro','{}'::text[],timestamptz '2026-01-01' + interval '13 seconds'),
 (0,E'Géographie : la ville',E'une rue','{}'::text[],timestamptz '2026-01-01' + interval '14 seconds'),
 (0,E'Géographie : la campagne',E'une vache','{}'::text[],timestamptz '2026-01-01' + interval '15 seconds'),
 (0,E'Géographie : les transports',E'un train','{}'::text[],timestamptz '2026-01-01' + interval '16 seconds'),
 (0,E'Géographie : l’outre-mer',E'une île','{}'::text[],timestamptz '2026-01-01' + interval '17 seconds'),
 (0,E'Sciences : les états de l’eau',E'la glace','{}'::text[],timestamptz '2026-01-01' + interval '18 seconds'),
 (0,E'Sciences : le cycle de l’eau',E'la pluie','{}'::text[],timestamptz '2026-01-01' + interval '19 seconds'),
 (0,E'Sciences : le système solaire',E'une planète','{}'::text[],timestamptz '2026-01-01' + interval '20 seconds'),
 (0,E'Sciences : la Lune',E'la lune','{}'::text[],timestamptz '2026-01-01' + interval '21 seconds'),
 (0,E'Sciences : le corps humain',E'la tête','{}'::text[],timestamptz '2026-01-01' + interval '22 seconds'),
 (0,E'Sciences : l’alimentation',E'une pomme','{}'::text[],timestamptz '2026-01-01' + interval '23 seconds'),
 (0,E'Sciences : les plantes',E'une graine','{}'::text[],timestamptz '2026-01-01' + interval '24 seconds'),
 (0,E'Sciences : les chaînes alimentaires',E'un lapin','{}'::text[],timestamptz '2026-01-01' + interval '25 seconds'),
 (0,E'Sciences : la faune de la forêt',E'une biche','{}'::text[],timestamptz '2026-01-01' + interval '26 seconds'),
 (0,E'Sciences : les arbres',E'un arbre','{}'::text[],timestamptz '2026-01-01' + interval '27 seconds'),
 (0,E'Sciences : la classification des animaux',E'un animal','{}'::text[],timestamptz '2026-01-01' + interval '28 seconds'),
 (0,E'Sciences : la naissance des animaux',E'un poussin','{}'::text[],timestamptz '2026-01-01' + interval '29 seconds'),
 (0,E'Sciences : les abeilles et les fleurs',E'le miel','{}'::text[],timestamptz '2026-01-01' + interval '30 seconds'),
 (0,E'Sciences : la mare, un milieu de vie',E'la mare','{}'::text[],timestamptz '2026-01-01' + interval '31 seconds'),
 (0,E'Sciences : les animaux en hiver',E'un ours','{}'::text[],timestamptz '2026-01-01' + interval '32 seconds'),
 (0,E'Sciences : le cerveau',E'une idée','{}'::text[],timestamptz '2026-01-01' + interval '33 seconds'),
 (0,E'Sciences : les cinq sens',E'la main','{}'::text[],timestamptz '2026-01-01' + interval '34 seconds'),
 (0,E'Sciences : grandir',E'un bébé','{}'::text[],timestamptz '2026-01-01' + interval '35 seconds'),
 (0,E'Sciences : le sommeil',E'un lit','{}'::text[],timestamptz '2026-01-01' + interval '36 seconds'),
 (0,E'Sciences : les robots et la programmation',E'un robot','{}'::text[],timestamptz '2026-01-01' + interval '37 seconds'),
 (0,E'Peintres : Léonard de Vinci',E'un dessin','{}'::text[],timestamptz '2026-01-01' + interval '38 seconds'),
 (0,E'Peintres : Claude Monet',E'une fleur','{}'::text[],timestamptz '2026-01-01' + interval '39 seconds'),
 (0,E'Peintres : Vincent Van Gogh',E'un tournesol','{}'::text[],timestamptz '2026-01-01' + interval '40 seconds'),
 (0,E'Peintres : Pablo Picasso',E'une forme','{}'::text[],timestamptz '2026-01-01' + interval '41 seconds'),
 (0,E'Peintres : Henri Matisse',E'le papier','{}'::text[],timestamptz '2026-01-01' + interval '42 seconds'),
 (0,E'Arts : la grotte de Lascaux',E'une grotte','{}'::text[],timestamptz '2026-01-01' + interval '43 seconds'),
 (0,E'Peintres : Paul Cézanne',E'la montagne','{}'::text[],timestamptz '2026-01-01' + interval '44 seconds'),
 (0,E'Arts : le musée du Louvre',E'un musée','{}'::text[],timestamptz '2026-01-01' + interval '45 seconds'),
 (0,E'Compositeurs : Mozart',E'le piano','{}'::text[],timestamptz '2026-01-01' + interval '46 seconds'),
 (0,E'Compositeurs : Vivaldi',E'un violon','{}'::text[],timestamptz '2026-01-01' + interval '47 seconds'),
 (0,E'Compositeurs : Beethoven',E'la musique','{}'::text[],timestamptz '2026-01-01' + interval '48 seconds'),
 (0,E'Compositeurs : Bach',E'une note','{}'::text[],timestamptz '2026-01-01' + interval '49 seconds'),
 (0,E'Compositeurs : Saint-Saëns',E'un lion','{}'::text[],timestamptz '2026-01-01' + interval '50 seconds'),
 (0,E'Compositeurs : Prokofiev',E'un loup','{}'::text[],timestamptz '2026-01-01' + interval '51 seconds'),
 (0,E'Compositeurs : Debussy',E'la mer','{}'::text[],timestamptz '2026-01-01' + interval '52 seconds'),
 (0,E'Musique : l’orchestre',E'une flûte','{}'::text[],timestamptz '2026-01-01' + interval '53 seconds'),
 (0,E'Littérature : La Fontaine',E'une fable','{}'::text[],timestamptz '2026-01-01' + interval '54 seconds'),
 (0,E'Littérature : Charles Perrault',E'une fée','{}'::text[],timestamptz '2026-01-01' + interval '55 seconds'),
 (0,E'Littérature : Jules Verne',E'un voyage','{}'::text[],timestamptz '2026-01-01' + interval '56 seconds'),
 (0,E'Littérature : la bibliothèque',E'un livre','{}'::text[],timestamptz '2026-01-01' + interval '57 seconds'),
 (0,E'EMC : les symboles de la République',E'un drapeau','{}'::text[],timestamptz '2026-01-01' + interval '58 seconds'),
 (0,E'Sport : les Jeux olympiques',E'un sport','{}'::text[],timestamptz '2026-01-01' + interval '59 seconds'),
 (0,E'EMC : le recyclage',E'un carton','{}'::text[],timestamptz '2026-01-01' + interval '60 seconds'),
 (0,E'EMC : les droits de l’enfant',E'un enfant','{}'::text[],timestamptz '2026-01-01' + interval '61 seconds'),
 (0,E'EMC : la laïcité',E'la loi','{}'::text[],timestamptz '2026-01-01' + interval '62 seconds'),
 (0,E'EMC : l’égalité filles-garçons',E'une fille','{}'::text[],timestamptz '2026-01-01' + interval '63 seconds'),
 (0,E'EMC : le harcèlement',E'un ami','{}'::text[],timestamptz '2026-01-01' + interval '64 seconds'),
 (0,E'EMC : les élections',E'un vote','{}'::text[],timestamptz '2026-01-01' + interval '65 seconds'),
 (0,E'Sport : le handisport',E'une course','{}'::text[],timestamptz '2026-01-01' + interval '66 seconds'),
 (0,E'Sport : le Tour de France',E'un vélo','{}'::text[],timestamptz '2026-01-01' + interval '67 seconds'),
 (1,E'Histoire : les Gaulois',E'des guerriers gaulois\nles huttes rondes\ndes forêts profondes\nles sangliers sauvages\ndes casques brillants',array[E'guerriers',E'huttes']::text[],timestamptz '2026-01-01' + interval '68 seconds'),
 (1,E'Histoire : Alésia',E'des chefs courageux\nles soldats romains\ndes murs solides\nles armes lourdes\ndes batailles terribles',array[E'soldats',E'batailles']::text[],timestamptz '2026-01-01' + interval '69 seconds'),
 (1,E'Histoire : la Gaule romaine',E'des routes droites\nles villes romaines\ndes arènes immenses\nles thermes chauds\ndes ponts solides',array[E'routes',E'arènes']::text[],timestamptz '2026-01-01' + interval '70 seconds'),
 (1,E'Histoire : Clovis',E'des rois francs\nles guerriers armés\ndes vases précieux\nles églises anciennes\ndes peuples voisins',array[E'guerriers',E'précieux']::text[],timestamptz '2026-01-01' + interval '71 seconds'),
 (1,E'Histoire : Charlemagne',E'des empereurs puissants\nles écoles nouvelles\ndes moines savants\nles livres rares\ndes messagers rapides',array[E'empereurs',E'moines']::text[],timestamptz '2026-01-01' + interval '72 seconds'),
 (1,E'Histoire : les châteaux forts',E'des tours carrées\nles murailles épaisses\ndes fossés profonds\nles donjons sombres\ndes portes lourdes',array[E'murailles',E'fossés']::text[],timestamptz '2026-01-01' + interval '73 seconds'),
 (1,E'Histoire : les chevaliers',E'des chevaliers vaillants\nles épées tranchantes\ndes chevaux rapides\nles armures brillantes\ndes tournois célèbres',array[E'chevaliers',E'armures']::text[],timestamptz '2026-01-01' + interval '74 seconds'),
 (1,E'Histoire : les cathédrales',E'des cathédrales gothiques\nles vitraux colorés\ndes voûtes hautes\nles cloches sonores\ndes statues sculptées',array[E'vitraux',E'voûtes']::text[],timestamptz '2026-01-01' + interval '75 seconds'),
 (1,E'Histoire : Jeanne d’Arc',E'des armées anglaises\nles villes assiégées\ndes bannières blanches\nles soldats fatigués\ndes combats difficiles',array[E'armées',E'assiégées']::text[],timestamptz '2026-01-01' + interval '76 seconds'),
 (1,E'Histoire : la Renaissance',E'des châteaux royaux\nles jardins fleuris\ndes artistes italiens\nles fêtes somptueuses\ndes peintures célèbres',array[E'châteaux',E'artistes']::text[],timestamptz '2026-01-01' + interval '77 seconds'),
 (1,E'Géographie : les fleuves',E'des fleuves longs\nles rivières calmes\ndes eaux claires\nles berges vertes\ndes bateaux plats',array[E'fleuves',E'berges']::text[],timestamptz '2026-01-01' + interval '78 seconds'),
 (1,E'Géographie : les montagnes',E'des sommets enneigés\nles vallées profondes\ndes glaciers immenses\nles sentiers étroits\ndes lacs gelés',array[E'sommets',E'glaciers']::text[],timestamptz '2026-01-01' + interval '79 seconds'),
 (1,E'Géographie : le littoral',E'des plages sableuses\nles falaises blanches\ndes ports animés\nles vagues hautes\ndes phares lumineux',array[E'falaises',E'phares']::text[],timestamptz '2026-01-01' + interval '80 seconds'),
 (1,E'Géographie : Paris',E'des monuments célèbres\nles ponts anciens\ndes musées immenses\nles rues animées\ndes jardins publics',array[E'monuments',E'musées']::text[],timestamptz '2026-01-01' + interval '81 seconds'),
 (1,E'Géographie : la ville',E'des immeubles modernes\nles rues bruyantes\ndes magasins ouverts\nles parcs verts\ndes quartiers neufs',array[E'immeubles',E'quartiers']::text[],timestamptz '2026-01-01' + interval '82 seconds'),
 (1,E'Géographie : la campagne',E'des champs immenses\nles vaches laitières\ndes fermes isolées\nles tracteurs rouges\ndes prés verts',array[E'tracteurs',E'laitières']::text[],timestamptz '2026-01-01' + interval '83 seconds'),
 (1,E'Géographie : les transports',E'des trains rapides\nles avions modernes\ndes routes encombrées\nles bus électriques\ndes vélos légers',array[E'trains',E'électriques']::text[],timestamptz '2026-01-01' + interval '84 seconds'),
 (1,E'Géographie : l’outre-mer',E'des îles lointaines\nles plages tropicales\ndes volcans actifs\nles forêts humides\ndes fruits exotiques',array[E'îles',E'tropicales']::text[],timestamptz '2026-01-01' + interval '85 seconds'),
 (1,E'Sciences : les états de l’eau',E'des glaçons froids\nles gouttes fines\ndes nuages blancs\nles flaques gelées\ndes vapeurs chaudes',array[E'glaçons',E'gouttes']::text[],timestamptz '2026-01-01' + interval '86 seconds'),
 (1,E'Sciences : le cycle de l’eau',E'des pluies fortes\nles nuages gris\ndes sources fraîches\nles océans immenses\ndes orages violents',array[E'océans',E'orages']::text[],timestamptz '2026-01-01' + interval '87 seconds'),
 (1,E'Sciences : le système solaire',E'des planètes lointaines\nles étoiles brillantes\ndes comètes rapides\nles anneaux glacés\ndes astres lumineux',array[E'planètes',E'comètes']::text[],timestamptz '2026-01-01' + interval '88 seconds'),
 (1,E'Sciences : la Lune',E'des cratères profonds\nles nuits claires\ndes astronautes courageux\nles fusées puissantes\ndes pierres grises',array[E'cratères',E'astronautes']::text[],timestamptz '2026-01-01' + interval '89 seconds'),
 (1,E'Sciences : le corps humain',E'des os solides\nles muscles forts\ndes dents blanches\nles poumons sains\ndes articulations souples',array[E'muscles',E'articulations']::text[],timestamptz '2026-01-01' + interval '90 seconds'),
 (1,E'Sciences : l’alimentation',E'des repas équilibrés\nles fruits frais\ndes légumes verts\nles laitages crémeux\ndes pains complets',array[E'équilibrés',E'légumes']::text[],timestamptz '2026-01-01' + interval '91 seconds'),
 (1,E'Sciences : les plantes',E'des graines minuscules\nles racines longues\ndes tiges fines\nles feuilles vertes\ndes fleurs parfumées',array[E'graines',E'racines']::text[],timestamptz '2026-01-01' + interval '92 seconds'),
 (1,E'Sciences : les chaînes alimentaires',E'des animaux carnivores\nles herbivores paisibles\ndes proies faciles\nles prédateurs rusés\ndes insectes minuscules',array[E'carnivores',E'prédateurs']::text[],timestamptz '2026-01-01' + interval '93 seconds'),
 (1,E'Sciences : la faune de la forêt',E'des cerfs majestueux\nles biches craintives\ndes écureuils roux\nles hiboux nocturnes\ndes sangliers bruyants',array[E'écureuils',E'hiboux']::text[],timestamptz '2026-01-01' + interval '94 seconds'),
 (1,E'Sciences : les arbres',E'des chênes centenaires\nles feuilles dorées\ndes branches nues\nles bourgeons verts\ndes troncs épais',array[E'chênes',E'bourgeons']::text[],timestamptz '2026-01-01' + interval '95 seconds'),
 (1,E'Sciences : la classification des animaux',E'des animaux vertébrés\nles poissons argentés\ndes oiseaux migrateurs\nles mammifères marins\ndes reptiles venimeux',array[E'vertébrés',E'mammifères']::text[],timestamptz '2026-01-01' + interval '96 seconds'),
 (1,E'Sciences : la naissance des animaux',E'des œufs fragiles\nles poussins jaunes\ndes têtards noirs\nles chenilles velues\ndes agneaux nouveau-nés',array[E'poussins',E'chenilles']::text[],timestamptz '2026-01-01' + interval '97 seconds'),
 (1,E'Sciences : les abeilles et les fleurs',E'des abeilles butineuses\nles ruches pleines\ndes fleurs sauvages\nles rayons dorés\ndes papillons légers',array[E'abeilles',E'butineuses']::text[],timestamptz '2026-01-01' + interval '98 seconds'),
 (1,E'Sciences : la mare, un milieu de vie',E'des grenouilles vertes\nles roseaux hauts\ndes libellules bleues\nles nénuphars blancs\ndes escargots aquatiques',array[E'roseaux',E'libellules']::text[],timestamptz '2026-01-01' + interval '99 seconds'),
 (1,E'Sciences : les animaux en hiver',E'des marmottes endormies\nles hirondelles parties\ndes terriers profonds\nles loirs engourdis\ndes réserves cachées',array[E'marmottes',E'engourdis']::text[],timestamptz '2026-01-01' + interval '100 seconds'),
 (1,E'Sciences : le cerveau',E'des neurones actifs\nles pensées rapides\ndes souvenirs précieux\nles émotions fortes\ndes messages nerveux',array[E'neurones',E'nerveux']::text[],timestamptz '2026-01-01' + interval '101 seconds'),
 (1,E'Sciences : les cinq sens',E'des odeurs agréables\nles sons aigus\ndes goûts sucrés\nles couleurs vives\ndes surfaces rugueuses',array[E'odeurs',E'rugueuses']::text[],timestamptz '2026-01-01' + interval '102 seconds'),
 (1,E'Sciences : grandir',E'des enfants grands\nles corps changeants\ndes tailles différentes\nles dents définitives\ndes voix graves',array[E'différentes',E'définitives']::text[],timestamptz '2026-01-01' + interval '103 seconds'),
 (1,E'Sciences : le sommeil',E'des nuits calmes\nles rêves étranges\ndes siestes courtes\nles lits douillets\ndes réveils difficiles',array[E'rêves',E'douillets']::text[],timestamptz '2026-01-01' + interval '104 seconds'),
 (1,E'Sciences : les robots et la programmation',E'des robots programmables\nles capteurs précis\ndes moteurs électriques\nles ordinateurs puissants\ndes programmes simples',array[E'programmables',E'capteurs']::text[],timestamptz '2026-01-01' + interval '105 seconds'),
 (1,E'Peintres : Léonard de Vinci',E'des tableaux célèbres\nles inventions étonnantes\ndes machines volantes\nles dessins précis\ndes sourires mystérieux',array[E'inventions',E'mystérieux']::text[],timestamptz '2026-01-01' + interval '106 seconds'),
 (1,E'Peintres : Claude Monet',E'des nymphéas flottants\nles ponts japonais\ndes jardins fleuris\nles reflets changeants\ndes couleurs douces',array[E'nymphéas',E'reflets']::text[],timestamptz '2026-01-01' + interval '107 seconds'),
 (1,E'Peintres : Vincent Van Gogh',E'des tournesols jaunes\nles nuits étoilées\ndes champs dorés\nles ciels tourbillonnants\ndes pinceaux usés',array[E'tournesols',E'étoilées']::text[],timestamptz '2026-01-01' + interval '108 seconds'),
 (1,E'Peintres : Pablo Picasso',E'des formes géométriques\nles visages déformés\ndes couleurs vives\nles tableaux cubistes\ndes personnages étranges',array[E'géométriques',E'cubistes']::text[],timestamptz '2026-01-01' + interval '109 seconds'),
 (1,E'Peintres : Henri Matisse',E'des papiers découpés\nles couleurs joyeuses\ndes formes simples\nles poissons rouges\ndes danseurs légers',array[E'découpés',E'couleurs']::text[],timestamptz '2026-01-01' + interval '110 seconds'),
 (1,E'Arts : la grotte de Lascaux',E'des grottes profondes\nles chevaux peints\ndes taureaux immenses\nles parois sombres\ndes chasseurs préhistoriques',array[E'grottes',E'préhistoriques']::text[],timestamptz '2026-01-01' + interval '111 seconds'),
 (1,E'Peintres : Paul Cézanne',E'des montagnes lumineuses\nles pommes rouges\ndes paysages provençaux\nles pins verts\ndes toiles colorées',array[E'paysages',E'provençaux']::text[],timestamptz '2026-01-01' + interval '112 seconds'),
 (1,E'Arts : le musée du Louvre',E'des salles immenses\nles statues antiques\ndes visiteurs curieux\nles pyramides vitrées\ndes œuvres précieuses',array[E'visiteurs',E'œuvres']::text[],timestamptz '2026-01-01' + interval '113 seconds'),
 (1,E'Compositeurs : Mozart',E'des concerts magnifiques\nles opéras célèbres\ndes enfants doués\nles pianos anciens\ndes mélodies joyeuses',array[E'opéras',E'mélodies']::text[],timestamptz '2026-01-01' + interval '114 seconds'),
 (1,E'Compositeurs : Vivaldi',E'des violons aigus\nles saisons changeantes\ndes concertos joyeux\nles orages violents\ndes canaux vénitiens',array[E'concertos',E'vénitiens']::text[],timestamptz '2026-01-01' + interval '115 seconds'),
 (1,E'Compositeurs : Beethoven',E'des symphonies puissantes\nles notes graves\ndes oreilles malades\nles orchestres complets\ndes chœurs immenses',array[E'symphonies',E'chœurs']::text[],timestamptz '2026-01-01' + interval '116 seconds'),
 (1,E'Compositeurs : Bach',E'des orgues immenses\nles églises allemandes\ndes cantates sacrées\nles tuyaux brillants\ndes musiciens talentueux',array[E'orgues',E'cantates']::text[],timestamptz '2026-01-01' + interval '117 seconds'),
 (1,E'Compositeurs : Saint-Saëns',E'des lions royaux\nles éléphants lourds\ndes poules bavardes\nles kangourous sauteurs\ndes cygnes gracieux',array[E'kangourous',E'cygnes']::text[],timestamptz '2026-01-01' + interval '118 seconds'),
 (1,E'Compositeurs : Prokofiev',E'des loups affamés\nles canards bavards\ndes oiseaux légers\nles chasseurs armés\ndes chats rusés',array[E'affamés',E'chasseurs']::text[],timestamptz '2026-01-01' + interval '119 seconds'),
 (1,E'Compositeurs : Debussy',E'des vagues puissantes\nles mers agitées\ndes notes légères\nles vents marins\ndes pianos sonores',array[E'vagues',E'marins']::text[],timestamptz '2026-01-01' + interval '120 seconds'),
 (1,E'Musique : l’orchestre',E'des violons fragiles\nles trompettes dorées\ndes tambours sonores\nles flûtes traversières\ndes harpes légères',array[E'trompettes',E'traversières']::text[],timestamptz '2026-01-01' + interval '121 seconds'),
 (1,E'Littérature : La Fontaine',E'des fables amusantes\nles corbeaux noirs\ndes renards rusés\nles fourmis travailleuses\ndes cigales imprudentes',array[E'fables',E'travailleuses']::text[],timestamptz '2026-01-01' + interval '122 seconds'),
 (1,E'Littérature : Charles Perrault',E'des contes merveilleux\nles fées gentilles\ndes loups méchants\nles citrouilles magiques\ndes bottes immenses',array[E'contes',E'citrouilles']::text[],timestamptz '2026-01-01' + interval '123 seconds'),
 (1,E'Littérature : Jules Verne',E'des voyages extraordinaires\nles fonds marins\ndes ballons géants\nles îles mystérieuses\ndes aventuriers courageux',array[E'voyages',E'aventuriers']::text[],timestamptz '2026-01-01' + interval '124 seconds'),
 (1,E'Littérature : la bibliothèque',E'des livres ouverts\nles albums illustrés\ndes lecteurs attentifs\nles étagères pleines\ndes histoires passionnantes',array[E'étagères',E'illustrés']::text[],timestamptz '2026-01-01' + interval '125 seconds'),
 (1,E'EMC : les symboles de la République',E'des drapeaux tricolores\nles mairies françaises\ndes citoyens libres\nles fêtes nationales\ndes bustes blancs',array[E'tricolores',E'citoyens']::text[],timestamptz '2026-01-01' + interval '126 seconds'),
 (1,E'Sport : les Jeux olympiques',E'des athlètes rapides\nles médailles dorées\ndes stades immenses\nles records mondiaux\ndes anneaux colorés',array[E'athlètes',E'mondiaux']::text[],timestamptz '2026-01-01' + interval '127 seconds'),
 (1,E'EMC : le recyclage',E'des bouteilles vides\nles poubelles jaunes\ndes déchets triés\nles papiers froissés\ndes sacs réutilisables',array[E'poubelles',E'réutilisables']::text[],timestamptz '2026-01-01' + interval '128 seconds'),
 (1,E'EMC : les droits de l’enfant',E'des enfants heureux\nles droits essentiels\ndes écoles ouvertes\nles familles aimantes\ndes jeux partagés',array[E'droits',E'essentiels']::text[],timestamptz '2026-01-01' + interval '129 seconds'),
 (1,E'EMC : la laïcité',E'les écoles publiques\ndes croyances différentes\nles religions variées\ndes citoyens libres\nles lois communes',array[E'croyances',E'religions']::text[],timestamptz '2026-01-01' + interval '130 seconds'),
 (1,E'EMC : l’égalité filles-garçons',E'des métiers variés\nles droits égaux\ndes filles sportives\nles garçons attentifs\ndes chances égales',array[E'métiers',E'égaux']::text[],timestamptz '2026-01-01' + interval '131 seconds'),
 (1,E'EMC : le harcèlement',E'des moqueries blessantes\nles paroles méchantes\ndes amis fidèles\nles adultes attentifs\ndes élèves solidaires',array[E'moqueries',E'solidaires']::text[],timestamptz '2026-01-01' + interval '132 seconds'),
 (1,E'EMC : les élections',E'des bulletins blancs\nles urnes transparentes\ndes électeurs nombreux\nles bureaux ouverts\ndes candidats sérieux',array[E'bulletins',E'urnes']::text[],timestamptz '2026-01-01' + interval '133 seconds'),
 (1,E'Sport : le handisport',E'des athlètes courageux\nles fauteuils roulants\ndes nageurs aveugles\nles médailles dorées\ndes épreuves difficiles',array[E'athlètes',E'fauteuils']::text[],timestamptz '2026-01-01' + interval '134 seconds'),
 (1,E'Sport : le Tour de France',E'des coureurs rapides\nles maillots jaunes\ndes cols escarpés\nles routes sinueuses\ndes spectateurs joyeux',array[E'maillots',E'escarpés']::text[],timestamptz '2026-01-01' + interval '135 seconds'),
 (2,E'Histoire : les Gaulois',E'Les Gaulois vivent dans des villages.',array[E'Gaulois',E'vivent']::text[],timestamptz '2026-01-01' + interval '136 seconds'),
 (2,E'Histoire : Alésia',E'Vercingétorix affronte les soldats de César.',array[E'affronte',E'soldats']::text[],timestamptz '2026-01-01' + interval '137 seconds'),
 (2,E'Histoire : la Gaule romaine',E'Les Romains construisent des routes droites.',array[E'construisent',E'droites']::text[],timestamptz '2026-01-01' + interval '138 seconds'),
 (2,E'Histoire : Clovis',E'Clovis devient le roi des Francs.',array[E'devient',E'Francs']::text[],timestamptz '2026-01-01' + interval '139 seconds'),
 (2,E'Histoire : Charlemagne',E'Charlemagne ouvre des écoles dans l’empire.',array[E'ouvre',E'écoles']::text[],timestamptz '2026-01-01' + interval '140 seconds'),
 (2,E'Histoire : les châteaux forts',E'Les seigneurs habitent dans des châteaux forts.',array[E'seigneurs',E'châteaux']::text[],timestamptz '2026-01-01' + interval '141 seconds'),
 (2,E'Histoire : les chevaliers',E'Le chevalier porte une lourde armure.',array[E'chevalier',E'armure']::text[],timestamptz '2026-01-01' + interval '142 seconds'),
 (2,E'Histoire : les cathédrales',E'Les bâtisseurs élèvent une immense cathédrale.',array[E'bâtisseurs',E'élèvent']::text[],timestamptz '2026-01-01' + interval '143 seconds'),
 (2,E'Histoire : Jeanne d’Arc',E'Jeanne d’Arc délivre la ville d’Orléans.',array[E'délivre',E'Orléans']::text[],timestamptz '2026-01-01' + interval '144 seconds'),
 (2,E'Histoire : la Renaissance',E'François Ier invite Léonard de Vinci.',array[E'invite',E'Léonard']::text[],timestamptz '2026-01-01' + interval '145 seconds'),
 (2,E'Géographie : les fleuves',E'La Seine traverse la ville de Paris.',array[E'traverse',E'Seine']::text[],timestamptz '2026-01-01' + interval '146 seconds'),
 (2,E'Géographie : les montagnes',E'Le mont Blanc domine les Alpes.',array[E'domine',E'Alpes']::text[],timestamptz '2026-01-01' + interval '147 seconds'),
 (2,E'Géographie : le littoral',E'Les pêcheurs rentrent au port le soir.',array[E'pêcheurs',E'rentrent']::text[],timestamptz '2026-01-01' + interval '148 seconds'),
 (2,E'Géographie : Paris',E'Les touristes visitent la tour Eiffel.',array[E'touristes',E'visitent']::text[],timestamptz '2026-01-01' + interval '149 seconds'),
 (2,E'Géographie : la ville',E'Les habitants prennent le métro chaque matin.',array[E'habitants',E'prennent']::text[],timestamptz '2026-01-01' + interval '150 seconds'),
 (2,E'Géographie : la campagne',E'Les agriculteurs récoltent le blé en été.',array[E'agriculteurs',E'récoltent']::text[],timestamptz '2026-01-01' + interval '151 seconds'),
 (2,E'Géographie : les transports',E'Le train rapide relie les grandes villes.',array[E'relie',E'grandes']::text[],timestamptz '2026-01-01' + interval '152 seconds'),
 (2,E'Géographie : l’outre-mer',E'Les Antilles comptent de nombreuses îles tropicales.',array[E'comptent',E'tropicales']::text[],timestamptz '2026-01-01' + interval '153 seconds'),
 (2,E'Sciences : les états de l’eau',E'Les glaçons fondent dans le verre.',array[E'glaçons',E'fondent']::text[],timestamptz '2026-01-01' + interval '154 seconds'),
 (2,E'Sciences : le cycle de l’eau',E'Les nuages apportent la pluie aux champs.',array[E'nuages',E'apportent']::text[],timestamptz '2026-01-01' + interval '155 seconds'),
 (2,E'Sciences : le système solaire',E'La Terre tourne autour du Soleil.',array[E'tourne',E'autour']::text[],timestamptz '2026-01-01' + interval '156 seconds'),
 (2,E'Sciences : la Lune',E'Neil Armstrong marche sur la Lune.',array[E'marche',E'Lune']::text[],timestamptz '2026-01-01' + interval '157 seconds'),
 (2,E'Sciences : le corps humain',E'Le squelette soutient tout notre corps.',array[E'squelette',E'soutient']::text[],timestamptz '2026-01-01' + interval '158 seconds'),
 (2,E'Sciences : l’alimentation',E'Nous mangeons des fruits chaque jour.',array[E'mangeons',E'fruits']::text[],timestamptz '2026-01-01' + interval '159 seconds'),
 (2,E'Sciences : les plantes',E'La petite graine devient une plante.',array[E'graine',E'devient']::text[],timestamptz '2026-01-01' + interval '160 seconds'),
 (2,E'Sciences : les chaînes alimentaires',E'Le renard chasse les lapins du bois.',array[E'chasse',E'lapins']::text[],timestamptz '2026-01-01' + interval '161 seconds'),
 (2,E'Sciences : la faune de la forêt',E'Le cerf vit dans la forêt.',array[E'cerf',E'forêt']::text[],timestamptz '2026-01-01' + interval '162 seconds'),
 (2,E'Sciences : les arbres',E'Les arbres perdent leurs feuilles en automne.',array[E'perdent',E'feuilles']::text[],timestamptz '2026-01-01' + interval '163 seconds'),
 (2,E'Sciences : la classification des animaux',E'Les mammifères allaitent toujours leurs petits.',array[E'mammifères',E'allaitent']::text[],timestamptz '2026-01-01' + interval '164 seconds'),
 (2,E'Sciences : la naissance des animaux',E'La poule couve ses œufs au nid.',array[E'couve',E'œufs']::text[],timestamptz '2026-01-01' + interval '165 seconds'),
 (2,E'Sciences : les abeilles et les fleurs',E'Les abeilles transportent le pollen des fleurs.',array[E'abeilles',E'transportent']::text[],timestamptz '2026-01-01' + interval '166 seconds'),
 (2,E'Sciences : la mare, un milieu de vie',E'La grenouille pond dans la mare.',array[E'grenouille',E'pond']::text[],timestamptz '2026-01-01' + interval '167 seconds'),
 (2,E'Sciences : les animaux en hiver',E'La marmotte dort pendant tout l’hiver.',array[E'marmotte',E'hiver']::text[],timestamptz '2026-01-01' + interval '168 seconds'),
 (2,E'Sciences : le cerveau',E'Le cerveau commande tous nos mouvements.',array[E'cerveau',E'commande']::text[],timestamptz '2026-01-01' + interval '169 seconds'),
 (2,E'Sciences : les cinq sens',E'Nous sentons les odeurs avec le nez.',array[E'sentons',E'odeurs']::text[],timestamptz '2026-01-01' + interval '170 seconds'),
 (2,E'Sciences : grandir',E'Les enfants grandissent de plusieurs centimètres.',array[E'grandissent',E'centimètres']::text[],timestamptz '2026-01-01' + interval '171 seconds'),
 (2,E'Sciences : le sommeil',E'Le sommeil aide notre cerveau à apprendre.',array[E'sommeil',E'cerveau']::text[],timestamptz '2026-01-01' + interval '172 seconds'),
 (2,E'Sciences : les robots et la programmation',E'Les élèves programment un petit robot.',array[E'programment',E'robot']::text[],timestamptz '2026-01-01' + interval '173 seconds'),
 (2,E'Peintres : Léonard de Vinci',E'Léonard de Vinci peint la Joconde.',array[E'peint',E'Joconde']::text[],timestamptz '2026-01-01' + interval '174 seconds'),
 (2,E'Peintres : Claude Monet',E'Claude Monet peint les nymphéas de Giverny.',array[E'peint',E'nymphéas']::text[],timestamptz '2026-01-01' + interval '175 seconds'),
 (2,E'Peintres : Vincent Van Gogh',E'Van Gogh peint des tournesols jaunes.',array[E'tournesols',E'jaunes']::text[],timestamptz '2026-01-01' + interval '176 seconds'),
 (2,E'Peintres : Pablo Picasso',E'Picasso dessine des visages très étranges.',array[E'dessine',E'visages']::text[],timestamptz '2026-01-01' + interval '177 seconds'),
 (2,E'Peintres : Henri Matisse',E'Matisse découpe des formes en papier.',array[E'découpe',E'formes']::text[],timestamptz '2026-01-01' + interval '178 seconds'),
 (2,E'Arts : la grotte de Lascaux',E'Les hommes préhistoriques peignent des animaux.',array[E'préhistoriques',E'peignent']::text[],timestamptz '2026-01-01' + interval '179 seconds'),
 (2,E'Peintres : Paul Cézanne',E'Cézanne peint souvent la montagne Sainte-Victoire.',array[E'souvent',E'montagne']::text[],timestamptz '2026-01-01' + interval '180 seconds'),
 (2,E'Arts : le musée du Louvre',E'Les visiteurs admirent les tableaux du Louvre.',array[E'visiteurs',E'admirent']::text[],timestamptz '2026-01-01' + interval '181 seconds'),
 (2,E'Compositeurs : Mozart',E'Le jeune Mozart joue du piano.',array[E'joue',E'piano']::text[],timestamptz '2026-01-01' + interval '182 seconds'),
 (2,E'Compositeurs : Vivaldi',E'Vivaldi compose Les Quatre Saisons pour violon.',array[E'compose',E'Saisons']::text[],timestamptz '2026-01-01' + interval '183 seconds'),
 (2,E'Compositeurs : Beethoven',E'Beethoven écrit neuf symphonies très célèbres.',array[E'symphonies',E'célèbres']::text[],timestamptz '2026-01-01' + interval '184 seconds'),
 (2,E'Compositeurs : Bach',E'Bach joue de l’orgue à l’église.',array[E'orgue',E'église']::text[],timestamptz '2026-01-01' + interval '185 seconds'),
 (2,E'Compositeurs : Saint-Saëns',E'Saint-Saëns imite les animaux en musique.',array[E'imite',E'animaux']::text[],timestamptz '2026-01-01' + interval '186 seconds'),
 (2,E'Compositeurs : Prokofiev',E'Le basson représente le grand-père de Pierre.',array[E'représente',E'grand-père']::text[],timestamptz '2026-01-01' + interval '187 seconds'),
 (2,E'Compositeurs : Debussy',E'Debussy compose une musique sur la mer.',array[E'compose',E'musique']::text[],timestamptz '2026-01-01' + interval '188 seconds'),
 (2,E'Musique : l’orchestre',E'Le violoniste accorde son violon ancien.',array[E'violoniste',E'accorde']::text[],timestamptz '2026-01-01' + interval '189 seconds'),
 (2,E'Littérature : La Fontaine',E'La cigale chante pendant tout l’été.',array[E'cigale',E'chante']::text[],timestamptz '2026-01-01' + interval '190 seconds'),
 (2,E'Littérature : Charles Perrault',E'Le Petit Poucet sème des cailloux blancs.',array[E'sème',E'cailloux']::text[],timestamptz '2026-01-01' + interval '191 seconds'),
 (2,E'Littérature : Jules Verne',E'Jules Verne raconte des voyages extraordinaires.',array[E'raconte',E'extraordinaires']::text[],timestamptz '2026-01-01' + interval '192 seconds'),
 (2,E'Littérature : la bibliothèque',E'Les élèves empruntent des livres d’aventures.',array[E'empruntent',E'aventures']::text[],timestamptz '2026-01-01' + interval '193 seconds'),
 (2,E'EMC : les symboles de la République',E'Le drapeau français flotte sur la mairie.',array[E'drapeau',E'flotte']::text[],timestamptz '2026-01-01' + interval '194 seconds'),
 (2,E'Sport : les Jeux olympiques',E'Les athlètes gagnent des médailles d’or.',array[E'athlètes',E'médailles']::text[],timestamptz '2026-01-01' + interval '195 seconds'),
 (2,E'EMC : le recyclage',E'Nous trions les déchets à la maison.',array[E'trions',E'déchets']::text[],timestamptz '2026-01-01' + interval '196 seconds'),
 (2,E'EMC : les droits de l’enfant',E'Tous les enfants ont le droit d’apprendre.',array[E'enfants',E'droit']::text[],timestamptz '2026-01-01' + interval '197 seconds'),
 (2,E'EMC : la laïcité',E'L’école publique accueille tous les enfants.',array[E'publique',E'accueille']::text[],timestamptz '2026-01-01' + interval '198 seconds'),
 (2,E'EMC : l’égalité filles-garçons',E'Les filles et les garçons sont égaux.',array[E'garçons',E'égaux']::text[],timestamptz '2026-01-01' + interval '199 seconds'),
 (2,E'EMC : le harcèlement',E'Les élèves protègent leur camarade en danger.',array[E'protègent',E'camarade']::text[],timestamptz '2026-01-01' + interval '200 seconds'),
 (2,E'EMC : les élections',E'Les citoyens votent pour élire le maire.',array[E'citoyens',E'élire']::text[],timestamptz '2026-01-01' + interval '201 seconds'),
 (2,E'Sport : le handisport',E'Les nageurs handisport gagnent des médailles.',array[E'handisport',E'médailles']::text[],timestamptz '2026-01-01' + interval '202 seconds'),
 (2,E'Sport : le Tour de France',E'Les coureurs cyclistes montent un col.',array[E'cyclistes',E'col']::text[],timestamptz '2026-01-01' + interval '203 seconds'),
 (3,E'Histoire : les Gaulois',E'Le chef gaulois et ses guerriers partiront demain à la chasse au sanglier.',array[E'guerriers',E'sanglier']::text[],timestamptz '2026-01-01' + interval '204 seconds'),
 (3,E'Histoire : Alésia',E'À Alésia, les guerriers gaulois sont encerclés et ils ont faim.',array[E'encerclés',E'faim']::text[],timestamptz '2026-01-01' + interval '205 seconds'),
 (3,E'Histoire : la Gaule romaine',E'Les Romains construisent des routes et on y verra bientôt passer des marchands.',array[E'construisent',E'marchands']::text[],timestamptz '2026-01-01' + interval '206 seconds'),
 (3,E'Histoire : Clovis',E'Clovis est le roi des Francs et il ira bientôt à Reims.',array[E'Francs',E'Reims']::text[],timestamptz '2026-01-01' + interval '207 seconds'),
 (3,E'Histoire : Charlemagne',E'Charlemagne sera couronné empereur à Rome et ses soldats seront fiers.',array[E'couronné',E'soldats']::text[],timestamptz '2026-01-01' + interval '208 seconds'),
 (3,E'Histoire : les châteaux forts',E'Le château fort a des murailles épaisses et ses tours sont hautes.',array[E'murailles',E'épaisses']::text[],timestamptz '2026-01-01' + interval '209 seconds'),
 (3,E'Histoire : les chevaliers',E'Un jour, l’écuyer sera chevalier et il ira aux tournois avec ses amis.',array[E'écuyer',E'tournois']::text[],timestamptz '2026-01-01' + interval '210 seconds'),
 (3,E'Histoire : les cathédrales',E'Les bâtisseurs élèveront ces voûtes de pierre et les vitraux laisseront entrer la lumière.',array[E'voûtes',E'vitraux']::text[],timestamptz '2026-01-01' + interval '211 seconds'),
 (3,E'Histoire : Jeanne d’Arc',E'Jeanne est une jeune paysanne et elle délivrera bientôt la ville d’Orléans.',array[E'paysanne',E'délivrera']::text[],timestamptz '2026-01-01' + interval '212 seconds'),
 (3,E'Histoire : la Renaissance',E'Le roi François Ier invite des artistes italiens et il fera construire Chambord.',array[E'artistes',E'construire']::text[],timestamptz '2026-01-01' + interval '213 seconds'),
 (3,E'Géographie : les fleuves',E'La Loire est le plus long fleuve de France et elle se jette dans l’océan.',array[E'fleuve',E'océan']::text[],timestamptz '2026-01-01' + interval '214 seconds'),
 (3,E'Géographie : les montagnes',E'En hiver, les chalets des Alpes sont couverts de neige et on fait du ski.',array[E'chalets',E'couverts']::text[],timestamptz '2026-01-01' + interval '215 seconds'),
 (3,E'Géographie : le littoral',E'Sur les côtes, on trouve des plages, des falaises et des ports animés.',array[E'falaises',E'animés']::text[],timestamptz '2026-01-01' + interval '216 seconds'),
 (3,E'Géographie : Paris',E'Paris est la capitale de la France et ses ponts sont célèbres.',array[E'capitale',E'célèbres']::text[],timestamptz '2026-01-01' + interval '217 seconds'),
 (3,E'Géographie : la ville',E'En ville, les rues sont animées et les parcs sont des lieux calmes.',array[E'animées',E'calmes']::text[],timestamptz '2026-01-01' + interval '218 seconds'),
 (3,E'Géographie : la campagne',E'Les agriculteurs cultivent le blé et ils élèvent des vaches dans les prés.',array[E'agriculteurs',E'élèvent']::text[],timestamptz '2026-01-01' + interval '219 seconds'),
 (3,E'Géographie : les transports',E'Pour aller loin, on prendra le train ou l’avion, car ils sont rapides.',array[E'prendra',E'rapides']::text[],timestamptz '2026-01-01' + interval '220 seconds'),
 (3,E'Géographie : l’outre-mer',E'La Guadeloupe et la Martinique sont des îles où il fait chaud toute l’année.',array[E'Martinique',E'îles']::text[],timestamptz '2026-01-01' + interval '221 seconds'),
 (3,E'Sciences : les états de l’eau',E'La glace est solide et elle fondra si on la chauffe.',array[E'solide',E'fondra']::text[],timestamptz '2026-01-01' + interval '222 seconds'),
 (3,E'Sciences : le cycle de l’eau',E'Quand les nuages sont lourds, il pleut et l’eau retournera à la mer.',array[E'nuages',E'retournera']::text[],timestamptz '2026-01-01' + interval '223 seconds'),
 (3,E'Sciences : le système solaire',E'La Terre et les sept autres planètes tournent autour du Soleil.',array[E'planètes',E'tournent']::text[],timestamptz '2026-01-01' + interval '224 seconds'),
 (3,E'Sciences : la Lune',E'La Lune tourne autour de la Terre et des astronautes y retourneront.',array[E'astronautes',E'retourneront']::text[],timestamptz '2026-01-01' + interval '225 seconds'),
 (3,E'Sciences : le corps humain',E'Le squelette soutient le corps et les muscles sont attachés aux os.',array[E'squelette',E'attachés']::text[],timestamptz '2026-01-01' + interval '226 seconds'),
 (3,E'Sciences : l’alimentation',E'Les fruits et les légumes apportent des vitamines et ils sont bons pour la santé.',array[E'légumes',E'vitamines']::text[],timestamptz '2026-01-01' + interval '227 seconds'),
 (3,E'Sciences : les plantes',E'La graine germe dans la terre et ses racines pousseront vers le bas.',array[E'germe',E'racines']::text[],timestamptz '2026-01-01' + interval '228 seconds'),
 (3,E'Sciences : les chaînes alimentaires',E'La chouette mange des souris et les souris mangent des graines.',array[E'chouette',E'souris']::text[],timestamptz '2026-01-01' + interval '229 seconds'),
 (3,E'Sciences : la faune de la forêt',E'Dans la forêt, les écureuils sont cachés et le hibou chassera cette nuit.',array[E'écureuils',E'chassera']::text[],timestamptz '2026-01-01' + interval '230 seconds'),
 (3,E'Sciences : les arbres',E'En automne, les feuilles sont jaunes et elles tomberont bientôt.',array[E'automne',E'tomberont']::text[],timestamptz '2026-01-01' + interval '231 seconds'),
 (3,E'Sciences : la classification des animaux',E'Les poissons, les oiseaux et les mammifères ont un squelette : ce sont des vertébrés.',array[E'squelette',E'vertébrés']::text[],timestamptz '2026-01-01' + interval '232 seconds'),
 (3,E'Sciences : la naissance des animaux',E'La poule couve ses œufs et les poussins naîtront dans trois semaines.',array[E'couve',E'naîtront']::text[],timestamptz '2026-01-01' + interval '233 seconds'),
 (3,E'Sciences : les abeilles et les fleurs',E'L’abeille butine les fleurs et elle transporte le pollen.',array[E'butine',E'pollen']::text[],timestamptz '2026-01-01' + interval '234 seconds'),
 (3,E'Sciences : la mare, un milieu de vie',E'Dans la mare, on trouve des grenouilles et elles mangent des insectes.',array[E'grenouilles',E'insectes']::text[],timestamptz '2026-01-01' + interval '235 seconds'),
 (3,E'Sciences : les animaux en hiver',E'En hiver, la marmotte dort et elle se réveillera au printemps.',array[E'marmotte',E'réveillera']::text[],timestamptz '2026-01-01' + interval '236 seconds'),
 (3,E'Sciences : le cerveau',E'Le cerveau est protégé par le crâne et il commande nos muscles.',array[E'protégé',E'crâne']::text[],timestamptz '2026-01-01' + interval '237 seconds'),
 (3,E'Sciences : les cinq sens',E'Nos cinq sens envoient des informations au cerveau et ils sont parfois trompés.',array[E'informations',E'trompés']::text[],timestamptz '2026-01-01' + interval '238 seconds'),
 (3,E'Sciences : grandir',E'Les enfants grandissent et le médecin notera leur taille dans le carnet de santé.',array[E'grandissent',E'carnet']::text[],timestamptz '2026-01-01' + interval '239 seconds'),
 (3,E'Sciences : le sommeil',E'Le sommeil est important et le cerveau range ce qu’on apprend.',array[E'sommeil',E'range']::text[],timestamptz '2026-01-01' + interval '240 seconds'),
 (3,E'Sciences : les robots et la programmation',E'Le robot a des capteurs et il avancera grâce à un programme.',array[E'capteurs',E'programme']::text[],timestamptz '2026-01-01' + interval '241 seconds'),
 (3,E'Peintres : Léonard de Vinci',E'Léonard de Vinci est un peintre et un inventeur qui a beaucoup d’idées.',array[E'inventeur',E'idées']::text[],timestamptz '2026-01-01' + interval '242 seconds'),
 (3,E'Peintres : Claude Monet',E'Claude Monet peint en plein air et il observe les reflets sur l’eau.',array[E'plein',E'reflets']::text[],timestamptz '2026-01-01' + interval '243 seconds'),
 (3,E'Peintres : Vincent Van Gogh',E'Van Gogh vit à Arles et ses tournesols deviendront célèbres.',array[E'tournesols',E'deviendront']::text[],timestamptz '2026-01-01' + interval '244 seconds'),
 (3,E'Peintres : Pablo Picasso',E'Picasso et ses amis inventent le cubisme et leurs tableaux sont étonnants.',array[E'cubisme',E'étonnants']::text[],timestamptz '2026-01-01' + interval '245 seconds'),
 (3,E'Peintres : Henri Matisse',E'Matisse découpe des formes dans des papiers colorés et il les colle.',array[E'découpe',E'colorés']::text[],timestamptz '2026-01-01' + interval '246 seconds'),
 (3,E'Arts : la grotte de Lascaux',E'Sur les parois de la grotte, on voit des chevaux et des taureaux peints.',array[E'parois',E'taureaux']::text[],timestamptz '2026-01-01' + interval '247 seconds'),
 (3,E'Peintres : Paul Cézanne',E'Cézanne peint souvent la montagne Sainte-Victoire et ses tableaux inspireront d’autres artistes.',array[E'montagne',E'inspireront']::text[],timestamptz '2026-01-01' + interval '248 seconds'),
 (3,E'Arts : le musée du Louvre',E'Le Louvre est un musée immense où l’on admirera des statues et des tableaux.',array[E'immense',E'statues']::text[],timestamptz '2026-01-01' + interval '249 seconds'),
 (3,E'Compositeurs : Mozart',E'À cinq ans, Mozart compose déjà et il donnera bientôt des concerts.',array[E'compose',E'concerts']::text[],timestamptz '2026-01-01' + interval '250 seconds'),
 (3,E'Compositeurs : Vivaldi',E'Vivaldi compose Les Quatre Saisons et on y entend l’orage.',array[E'compose',E'orage']::text[],timestamptz '2026-01-01' + interval '251 seconds'),
 (3,E'Compositeurs : Beethoven',E'Beethoven devient sourd, mais il continue à composer des symphonies.',array[E'sourd',E'symphonies']::text[],timestamptz '2026-01-01' + interval '252 seconds'),
 (3,E'Compositeurs : Bach',E'Bach joue de l’orgue et ses enfants deviendront aussi musiciens.',array[E'orgue',E'deviendront']::text[],timestamptz '2026-01-01' + interval '253 seconds'),
 (3,E'Compositeurs : Saint-Saëns',E'Dans Le Carnaval des animaux, on entend le lion et le cygne.',array[E'Carnaval',E'cygne']::text[],timestamptz '2026-01-01' + interval '254 seconds'),
 (3,E'Compositeurs : Prokofiev',E'Dans Pierre et le loup, la flûte joue l’oiseau et le hautbois joue le canard.',array[E'hautbois',E'canard']::text[],timestamptz '2026-01-01' + interval '255 seconds'),
 (3,E'Compositeurs : Debussy',E'Debussy aime la mer et sa musique fera entendre les vagues.',array[E'musique',E'vagues']::text[],timestamptz '2026-01-01' + interval '256 seconds'),
 (3,E'Musique : l’orchestre',E'Le chef d’orchestre dirige les musiciens et ils joueront ensemble.',array[E'orchestre',E'joueront']::text[],timestamptz '2026-01-01' + interval '257 seconds'),
 (3,E'Littérature : La Fontaine',E'La cigale chante tout l’été et elle aura faim en hiver.',array[E'cigale',E'faim']::text[],timestamptz '2026-01-01' + interval '258 seconds'),
 (3,E'Littérature : Charles Perrault',E'Le Petit Chaperon rouge rencontre le loup et la fillette aura très peur.',array[E'Chaperon',E'rencontre']::text[],timestamptz '2026-01-01' + interval '259 seconds'),
 (3,E'Littérature : Jules Verne',E'Les héros de Jules Verne voyagent sous les mers et dans les airs.',array[E'héros',E'voyagent']::text[],timestamptz '2026-01-01' + interval '260 seconds'),
 (3,E'Littérature : la bibliothèque',E'À la bibliothèque, on emprunte des livres et on les rendra à temps.',array[E'emprunte',E'rendra']::text[],timestamptz '2026-01-01' + interval '261 seconds'),
 (3,E'EMC : les symboles de la République',E'Le drapeau français est bleu, blanc et rouge, et il flotte sur la mairie.',array[E'drapeau',E'flotte']::text[],timestamptz '2026-01-01' + interval '262 seconds'),
 (3,E'Sport : les Jeux olympiques',E'Les prochains Jeux olympiques d’été auront lieu à Los Angeles, en 2028.',array[E'olympiques',E'auront']::text[],timestamptz '2026-01-01' + interval '263 seconds'),
 (3,E'EMC : le recyclage',E'On trie les déchets, et les bouteilles en plastique deviendront de nouveaux objets.',array[E'déchets',E'deviendront']::text[],timestamptz '2026-01-01' + interval '264 seconds'),
 (3,E'EMC : les droits de l’enfant',E'Tous les enfants ont le droit d’aller à l’école et d’être soignés.',array[E'droit',E'soignés']::text[],timestamptz '2026-01-01' + interval '265 seconds'),
 (3,E'EMC : la laïcité',E'À l’école publique, chacun est libre de croire ou de ne pas croire.',array[E'publique',E'croire']::text[],timestamptz '2026-01-01' + interval '266 seconds'),
 (3,E'EMC : l’égalité filles-garçons',E'Plus tard, les filles et les garçons pourront choisir le métier qu’ils aiment.',array[E'pourront',E'métier']::text[],timestamptz '2026-01-01' + interval '267 seconds'),
 (3,E'EMC : le harcèlement',E'Si un camarade est harcelé, nous préviendrons tout de suite un adulte.',array[E'harcelé',E'préviendrons']::text[],timestamptz '2026-01-01' + interval '268 seconds'),
 (3,E'EMC : les élections',E'Dimanche, les électeurs iront voter et ils glisseront leur bulletin dans l’urne.',array[E'électeurs',E'bulletin']::text[],timestamptz '2026-01-01' + interval '269 seconds'),
 (3,E'Sport : le handisport',E'Les athlètes en fauteuil roulant participeront aux prochains Jeux paralympiques.',array[E'fauteuil',E'paralympiques']::text[],timestamptz '2026-01-01' + interval '270 seconds'),
 (3,E'Sport : le Tour de France',E'Cet été, les coureurs du Tour de France grimperont les cols des Alpes.',array[E'coureurs',E'grimperont']::text[],timestamptz '2026-01-01' + interval '271 seconds'),
 (4,E'Histoire : les Gaulois',E'Autrefois, les Gaulois vivaient dans des villages entourés de forêts. Ils chassaient les sangliers et ils élevaient des chevaux.','{}'::text[],timestamptz '2026-01-01' + interval '272 seconds'),
 (4,E'Histoire : Alésia',E'En 52 avant Jésus-Christ, César a encerclé la ville d’Alésia. Les guerriers gaulois manquaient de nourriture.','{}'::text[],timestamptz '2026-01-01' + interval '273 seconds'),
 (4,E'Histoire : la Gaule romaine',E'Les Romains ont construit des routes, des aqueducs et des théâtres. Dans les villes, les habitants allaient aux thermes.','{}'::text[],timestamptz '2026-01-01' + interval '274 seconds'),
 (4,E'Histoire : Clovis',E'Clovis voulait agrandir son royaume. Il a combattu de nombreux peuples voisins et il a gagné plusieurs batailles.','{}'::text[],timestamptz '2026-01-01' + interval '275 seconds'),
 (4,E'Histoire : Charlemagne',E'En l’an 800, le pape a couronné Charlemagne empereur. Dans les écoles, les enfants apprenaient à lire sur de vieux livres.','{}'::text[],timestamptz '2026-01-01' + interval '276 seconds'),
 (4,E'Histoire : les châteaux forts',E'Au Moyen Âge, les seigneurs habitaient dans des châteaux forts. Quand les ennemis sont arrivés, les gardes ont levé le pont-levis.','{}'::text[],timestamptz '2026-01-01' + interval '277 seconds'),
 (4,E'Histoire : les chevaliers',E'Le jeune écuyer soignait les chevaux de son seigneur. Un matin, il a été adoubé et il a reçu une épée.','{}'::text[],timestamptz '2026-01-01' + interval '278 seconds'),
 (4,E'Histoire : les cathédrales',E'Des centaines d’ouvriers travaillaient sur les chantiers des cathédrales. Les maîtres verriers ont fabriqué de magnifiques vitraux.','{}'::text[],timestamptz '2026-01-01' + interval '279 seconds'),
 (4,E'Histoire : Jeanne d’Arc',E'Jeanne d’Arc entendait des voix qui lui demandaient de sauver le royaume. En 1429, elle a délivré la ville d’Orléans.','{}'::text[],timestamptz '2026-01-01' + interval '280 seconds'),
 (4,E'Histoire : la Renaissance',E'François Ier admirait les artistes italiens. Il a invité Léonard de Vinci, qui est arrivé avec la Joconde.','{}'::text[],timestamptz '2026-01-01' + interval '281 seconds'),
 (4,E'Géographie : les fleuves',E'L’été dernier, nous avons navigué sur la Loire. Ses eaux brillaient et des oiseaux se posaient sur les bancs de sable.','{}'::text[],timestamptz '2026-01-01' + interval '282 seconds'),
 (4,E'Géographie : les montagnes',E'Pendant les vacances, nous marchions sur des sentiers étroits. Nous avons vu des marmottes et des vautours dans les Pyrénées.','{}'::text[],timestamptz '2026-01-01' + interval '283 seconds'),
 (4,E'Géographie : le littoral',E'Hier soir, les bateaux de pêche rentraient au port. Sur la falaise, un vieux phare a éclairé les vagues toute la nuit.','{}'::text[],timestamptz '2026-01-01' + interval '284 seconds'),
 (4,E'Géographie : Paris',E'Autrefois, Paris s’appelait Lutèce. Au fil des siècles, les rois y ont fait construire des palais et des châteaux.','{}'::text[],timestamptz '2026-01-01' + interval '285 seconds'),
 (4,E'Géographie : la ville',E'Il y a cent ans, notre ville était petite. Puis on a construit des immeubles, des écoles et de nouveaux quartiers.','{}'::text[],timestamptz '2026-01-01' + interval '286 seconds'),
 (4,E'Géographie : la campagne',E'Autrefois, les paysans labouraient les champs avec des chevaux. Puis les tracteurs sont arrivés et le travail est devenu plus facile.','{}'::text[],timestamptz '2026-01-01' + interval '287 seconds'),
 (4,E'Géographie : les transports',E'Autrefois, les gens voyageaient à cheval ou en diligence. Puis on a inventé le train et les trajets sont devenus plus courts.','{}'::text[],timestamptz '2026-01-01' + interval '288 seconds'),
 (4,E'Géographie : l’outre-mer',E'L’an dernier, ma cousine est partie à La Réunion. Elle a vu un volcan actif, des cascades et des oiseaux magnifiques.','{}'::text[],timestamptz '2026-01-01' + interval '289 seconds'),
 (4,E'Sciences : les états de l’eau',E'Hier, nous avons chauffé des glaçons dans une casserole. Ils ont fondu, puis l’eau bouillait et la vapeur montait.','{}'::text[],timestamptz '2026-01-01' + interval '290 seconds'),
 (4,E'Sciences : le cycle de l’eau',E'Ce matin, le ciel était gris et menaçant. Vers midi, il a plu et l’eau a rempli les ruisseaux.','{}'::text[],timestamptz '2026-01-01' + interval '291 seconds'),
 (4,E'Sciences : le système solaire',E'Autrefois, on pensait que le Soleil tournait autour de la Terre. Galilée a observé le ciel et il a découvert des lunes autour de Jupiter.','{}'::text[],timestamptz '2026-01-01' + interval '292 seconds'),
 (4,E'Sciences : la Lune',E'En juillet 1969, des millions de personnes regardaient la télévision. Ce jour-là, Neil Armstrong a marché sur la Lune.','{}'::text[],timestamptz '2026-01-01' + interval '293 seconds'),
 (4,E'Sciences : le corps humain',E'Lundi, Lucas est tombé de vélo et il avait très mal au bras. Le médecin a vu que l’os était cassé.','{}'::text[],timestamptz '2026-01-01' + interval '294 seconds'),
 (4,E'Sciences : l’alimentation',E'Autrefois, les choux et les poireaux venaient du jardin. Nous avons appris qu’il faut manger des repas variés.','{}'::text[],timestamptz '2026-01-01' + interval '295 seconds'),
 (4,E'Sciences : les plantes',E'En classe, nous avons semé des graines de haricot. Chaque jour, nous les arrosions et les tiges poussaient vers la lumière.','{}'::text[],timestamptz '2026-01-01' + interval '296 seconds'),
 (4,E'Sciences : les chaînes alimentaires',E'Dans la forêt, un écureuil grignotait une noisette. Plus loin, un renard a guetté les oiseaux pendant longtemps.','{}'::text[],timestamptz '2026-01-01' + interval '297 seconds'),
 (4,E'Sciences : la faune de la forêt',E'Hier, nous marchions en silence dans la forêt. Soudain, nous avons aperçu deux chevreuils.','{}'::text[],timestamptz '2026-01-01' + interval '298 seconds'),
 (4,E'Sciences : les arbres',E'L’automne dernier, nous avons ramassé des feuilles dans la cour. Elles étaient jaunes, rouges et brunes.','{}'::text[],timestamptz '2026-01-01' + interval '299 seconds'),
 (4,E'Sciences : la classification des animaux',E'Hier, nous avons observé des animaux de la mare. Nous les avons rangés selon leurs points communs.','{}'::text[],timestamptz '2026-01-01' + interval '300 seconds'),
 (4,E'Sciences : la naissance des animaux',E'Chaque jour, nous regardions les œufs dans la couveuse. Au bout de vingt et un jours, un poussin a percé sa coquille.','{}'::text[],timestamptz '2026-01-01' + interval '301 seconds'),
 (4,E'Sciences : les abeilles et les fleurs',E'Mon oncle apiculteur m’a montré ses ruches. Les abeilles rapportaient du pollen sur leurs pattes.','{}'::text[],timestamptz '2026-01-01' + interval '302 seconds'),
 (4,E'Sciences : la mare, un milieu de vie',E'Des têtards nageaient près des roseaux. Nous avons pêché de petits animaux, puis nous les avons remis dans l’eau.','{}'::text[],timestamptz '2026-01-01' + interval '303 seconds'),
 (4,E'Sciences : les animaux en hiver',E'L’hiver dernier, mon grand-père a trouvé un hérisson endormi. L’animal hibernait sous un tas de feuilles.','{}'::text[],timestamptz '2026-01-01' + interval '304 seconds'),
 (4,E'Sciences : le cerveau',E'Autrefois, on ne savait pas comment fonctionnait le cerveau. Les savants ont découvert qu’il contenait des milliards de neurones.','{}'::text[],timestamptz '2026-01-01' + interval '305 seconds'),
 (4,E'Sciences : les cinq sens',E'Pendant l’atelier, nous avions les yeux bandés. Nous avons goûté des aliments et nous avons deviné leur nom.','{}'::text[],timestamptz '2026-01-01' + interval '306 seconds'),
 (4,E'Sciences : grandir',E'Quand j’étais bébé, je mesurais cinquante centimètres. Chaque année, mes parents ont noté ma taille sur le mur.','{}'::text[],timestamptz '2026-01-01' + interval '307 seconds'),
 (4,E'Sciences : le sommeil',E'Hier soir, Léo regardait des vidéos très tard. Ce matin, il a bâillé toute la journée.','{}'::text[],timestamptz '2026-01-01' + interval '308 seconds'),
 (4,E'Sciences : les robots et la programmation',E'Mardi, nous avons programmé un petit robot. Au début, il se trompait de chemin.','{}'::text[],timestamptz '2026-01-01' + interval '309 seconds'),
 (4,E'Peintres : Léonard de Vinci',E'Léonard de Vinci observait les oiseaux pour comprendre leur vol. Il a dessiné des machines étonnantes et des canaux.','{}'::text[],timestamptz '2026-01-01' + interval '310 seconds'),
 (4,E'Peintres : Claude Monet',E'Claude Monet peignait souvent au bord de l’eau. Un jour, il a peint un port au lever du soleil.','{}'::text[],timestamptz '2026-01-01' + interval '311 seconds'),
 (4,E'Peintres : Vincent Van Gogh',E'Vincent Van Gogh peignait avec des couleurs très vives. À Arles, il a peint des tournesols et des champs de blé avec des corbeaux.','{}'::text[],timestamptz '2026-01-01' + interval '312 seconds'),
 (4,E'Peintres : Pablo Picasso',E'Quand il était enfant, Picasso dessinait déjà très bien. Plus tard, il est parti vivre à Paris et il a inventé une nouvelle façon de peindre.','{}'::text[],timestamptz '2026-01-01' + interval '313 seconds'),
 (4,E'Peintres : Henri Matisse',E'Henri Matisse aimait les couleurs vives. Malade, il ne pouvait plus tenir ses pinceaux, alors il a découpé des formes en papier.','{}'::text[],timestamptz '2026-01-01' + interval '314 seconds'),
 (4,E'Arts : la grotte de Lascaux',E'En 1940, quatre adolescents se promenaient dans les bois. Ils ont découvert une grotte ornée de chevaux et de taureaux.','{}'::text[],timestamptz '2026-01-01' + interval '315 seconds'),
 (4,E'Peintres : Paul Cézanne',E'Paul Cézanne partait chaque jour peindre dans la campagne. Il a peint de nombreuses fois la montagne Sainte-Victoire.','{}'::text[],timestamptz '2026-01-01' + interval '316 seconds'),
 (4,E'Arts : le musée du Louvre',E'Le Louvre était autrefois un palais royal. En 1989, on a construit une pyramide de verre dans sa cour.','{}'::text[],timestamptz '2026-01-01' + interval '317 seconds'),
 (4,E'Compositeurs : Mozart',E'Le petit Mozart jouait du clavecin dès l’âge de trois ans. Son père l’a emmené à travers l’Europe pour donner des concerts.','{}'::text[],timestamptz '2026-01-01' + interval '318 seconds'),
 (4,E'Compositeurs : Vivaldi',E'Antonio Vivaldi vivait à Venise et il enseignait le violon. Il a composé des centaines de concertos.','{}'::text[],timestamptz '2026-01-01' + interval '319 seconds'),
 (4,E'Compositeurs : Beethoven',E'Beethoven jouait du piano avec beaucoup de talent. Vers trente ans, il a commencé à perdre l’ouïe.','{}'::text[],timestamptz '2026-01-01' + interval '320 seconds'),
 (4,E'Compositeurs : Bach',E'Chaque semaine, Bach composait une cantate pour l’office du dimanche. Il a eu vingt enfants.','{}'::text[],timestamptz '2026-01-01' + interval '321 seconds'),
 (4,E'Compositeurs : Saint-Saëns',E'Camille Saint-Saëns était un enfant très doué. Il a composé Le Carnaval des animaux pour amuser ses amis.','{}'::text[],timestamptz '2026-01-01' + interval '322 seconds'),
 (4,E'Compositeurs : Prokofiev',E'En 1936, Prokofiev a écrit Pierre et le loup. Il voulait faire découvrir les instruments aux enfants.','{}'::text[],timestamptz '2026-01-01' + interval '323 seconds'),
 (4,E'Compositeurs : Debussy',E'Claude Debussy passait des heures à écouter les vagues. Il a composé une œuvre pour orchestre qui s’appelle La Mer.','{}'::text[],timestamptz '2026-01-01' + interval '324 seconds'),
 (4,E'Musique : l’orchestre',E'Samedi, les musiciens ont accordé leurs instruments. Les violons jouaient doucement et les tambours résonnaient.','{}'::text[],timestamptz '2026-01-01' + interval '325 seconds'),
 (4,E'Littérature : La Fontaine',E'Jean de La Fontaine vivait au temps de Louis XIV. Il a écrit des fables où les animaux parlent.','{}'::text[],timestamptz '2026-01-01' + interval '326 seconds'),
 (4,E'Littérature : Charles Perrault',E'Le Petit Poucet avait six frères. Un soir, leurs parents les ont perdus dans la forêt.','{}'::text[],timestamptz '2026-01-01' + interval '327 seconds'),
 (4,E'Littérature : Jules Verne',E'Jules Verne regardait les bateaux dans le port de Nantes. Plus tard, il a écrit des romans pleins d’aventures.','{}'::text[],timestamptz '2026-01-01' + interval '328 seconds'),
 (4,E'Littérature : la bibliothèque',E'Mardi, la bibliothécaire nous a lu une histoire. Ensuite, chaque élève a choisi un livre sur les animaux.','{}'::text[],timestamptz '2026-01-01' + interval '329 seconds'),
 (4,E'EMC : les symboles de la République',E'Le 14 juillet, les soldats défilaient sur les Champs-Élysées. Le soir, nous avons admiré de beaux feux d’artifice.','{}'::text[],timestamptz '2026-01-01' + interval '330 seconds'),
 (4,E'Sport : les Jeux olympiques',E'Pendant l’été 2024, les Jeux olympiques ont eu lieu à Paris. Nous regardions les épreuves à la télévision.','{}'::text[],timestamptz '2026-01-01' + interval '331 seconds'),
 (4,E'EMC : le recyclage',E'Autrefois, on jetait tous les déchets dans la même poubelle. Aujourd’hui, nous avons appris à trier les journaux et les cartons.','{}'::text[],timestamptz '2026-01-01' + interval '332 seconds'),
 (4,E'EMC : les droits de l’enfant',E'Autrefois, beaucoup d’enfants travaillaient dans les usines. En 1989, de nombreux pays ont adopté la Convention des droits de l’enfant.','{}'::text[],timestamptz '2026-01-01' + interval '333 seconds'),
 (4,E'EMC : la laïcité',E'En 1905, la France a voté une loi qui sépare les Églises et l’État. Avant, la religion catholique jouait un grand rôle dans la vie publique.','{}'::text[],timestamptz '2026-01-01' + interval '334 seconds'),
 (4,E'EMC : l’égalité filles-garçons',E'Autrefois, les femmes ne pouvaient pas voter en France. Elles ont obtenu ce droit en 1944.','{}'::text[],timestamptz '2026-01-01' + interval '335 seconds'),
 (4,E'EMC : le harcèlement',E'Pendant plusieurs semaines, des élèves se moquaient de Sami dans la cour. Un jour, son amie Lina a prévenu la maîtresse.','{}'::text[],timestamptz '2026-01-01' + interval '336 seconds'),
 (4,E'EMC : les élections',E'Hier, les élèves ont élu leurs délégués de classe. Chaque enfant écrivait un prénom sur un petit papier.','{}'::text[],timestamptz '2026-01-01' + interval '337 seconds'),
 (4,E'Sport : le handisport',E'Le nageur aveugle entendait les encouragements du public. Grâce à son entraîneur, il a touché le mur le premier.','{}'::text[],timestamptz '2026-01-01' + interval '338 seconds'),
 (4,E'Sport : le Tour de France',E'Le premier Tour de France a eu lieu en 1903. Les coureurs roulaient sur des routes de terre avec de lourds vélos.','{}'::text[],timestamptz '2026-01-01' + interval '339 seconds'),
 (5,E'Histoire : les Gaulois',E'Les guerriers gaulois sont partis combattre les Romains. Ils sont restés courageux malgré le danger. Beaucoup sont tombés, mais leur chef a refusé de céder.','{}'::text[],timestamptz '2026-01-01' + interval '340 seconds'),
 (5,E'Histoire : Alésia',E'Les tribus gauloises se sont rassemblées autour de Vercingétorix. Les secours sont arrivés trop tard. Le chef est sorti de la ville pour déposer ses armes.','{}'::text[],timestamptz '2026-01-01' + interval '341 seconds'),
 (5,E'Histoire : la Gaule romaine',E'Après la conquête, de nombreux Romains sont venus s’installer en Gaule. Des villes nouvelles sont nées. Les enfants des familles riches sont allés étudier à l’école.','{}'::text[],timestamptz '2026-01-01' + interval '342 seconds'),
 (5,E'Histoire : Clovis',E'Clovis est devenu roi des Francs à quinze ans. Ses guerriers et lui sont partis conquérir de nouveaux territoires. Plus tard, le roi est allé à Reims pour être baptisé.','{}'::text[],timestamptz '2026-01-01' + interval '343 seconds'),
 (5,E'Histoire : Charlemagne',E'Charlemagne est devenu roi des Francs, puis empereur. Ses soldats sont allés combattre dans toute l’Europe. Il a envoyé des messagers chargés de contrôler les comtes.','{}'::text[],timestamptz '2026-01-01' + interval '344 seconds'),
 (5,E'Histoire : les châteaux forts',E'Quand l’ennemi est arrivé, les paysans sont entrés dans la cour du château. Les soldats sont montés sur les remparts. Ils ont commencé à lancer des flèches.','{}'::text[],timestamptz '2026-01-01' + interval '345 seconds'),
 (5,E'Histoire : les chevaliers',E'Les chevaliers sont arrivés de toutes les régions pour le tournoi. Deux cavaliers sont partis au galop. Leurs lances se sont brisées sur les boucliers.','{}'::text[],timestamptz '2026-01-01' + interval '346 seconds'),
 (5,E'Histoire : les cathédrales',E'En 2019, un incendie a détruit la toiture de Notre-Dame de Paris. Des artisans sont venus de toute la France. Ils sont restés cinq ans pour restaurer la cathédrale.','{}'::text[],timestamptz '2026-01-01' + interval '347 seconds'),
 (5,E'Histoire : Jeanne d’Arc',E'Jeanne est née à Domrémy, en Lorraine. À seize ans, elle est partie rencontrer le futur roi. Après la victoire d’Orléans, ils sont allés ensemble à Reims.','{}'::text[],timestamptz '2026-01-01' + interval '348 seconds'),
 (5,E'Histoire : la Renaissance',E'François Ier est monté sur le trône en 1515. Ses armées sont allées combattre en Italie. Le roi est revenu émerveillé par les palais italiens.','{}'::text[],timestamptz '2026-01-01' + interval '349 seconds'),
 (5,E'Géographie : les fleuves',E'La Seine est née sur un plateau de Bourgogne. Ce matin, les touristes sont montés sur un bateau. Ils sont passés sous les ponts de Paris.','{}'::text[],timestamptz '2026-01-01' + interval '350 seconds'),
 (5,E'Géographie : les montagnes',E'Les randonneurs sont partis tôt du refuge. Ils sont montés pendant trois heures. Arrivés au col, ils se sont arrêtés pour admirer le mont Blanc.','{}'::text[],timestamptz '2026-01-01' + interval '351 seconds'),
 (5,E'Géographie : le littoral',E'Pendant la tempête, les bateaux sont restés au port. Les vagues sont montées très haut. Le lendemain, les pêcheurs sont retournés en mer.','{}'::text[],timestamptz '2026-01-01' + interval '352 seconds'),
 (5,E'Géographie : Paris',E'La tour Eiffel a été construite pour l’Exposition universelle de 1889. Elle est devenue le symbole de Paris. Des millions de visiteurs sont montés à son sommet.','{}'::text[],timestamptz '2026-01-01' + interval '353 seconds'),
 (5,E'Géographie : la ville',E'Mes grands-parents sont nés à la campagne. Ils sont venus habiter en ville pour travailler. Ils se sont installés dans un petit appartement.','{}'::text[],timestamptz '2026-01-01' + interval '354 seconds'),
 (5,E'Géographie : la campagne',E'Nous sommes allés dans la ferme de mon oncle. Nous sommes arrivés au moment de la moisson. Le soir, nous sommes allés chercher les vaches au pré.','{}'::text[],timestamptz '2026-01-01' + interval '355 seconds'),
 (5,E'Géographie : les transports',E'Samedi, nous sommes partis à Marseille en train. Nous sommes montés dans le wagon numéro sept. Nous sommes descendus à la gare Saint-Charles.','{}'::text[],timestamptz '2026-01-01' + interval '356 seconds'),
 (5,E'Géographie : l’outre-mer',E'Mes cousins sont nés en Guyane. L’an dernier, ils sont venus en métropole pour la première fois. Ils ont été surpris par le froid de l’hiver.','{}'::text[],timestamptz '2026-01-01' + interval '357 seconds'),
 (5,E'Sciences : les états de l’eau',E'Cette nuit, la température est descendue sous zéro degré. L’eau des flaques est devenue de la glace. Vers midi, les flaques sont redevenues liquides.','{}'::text[],timestamptz '2026-01-01' + interval '358 seconds'),
 (5,E'Sciences : le cycle de l’eau',E'La goutte d’eau est partie de l’océan sous forme de vapeur. Elle est montée dans le ciel. Elle est tombée sous forme de neige sur les montagnes.','{}'::text[],timestamptz '2026-01-01' + interval '359 seconds'),
 (5,E'Sciences : le système solaire',E'En 1977, deux sondes sont parties de la Terre. Elles sont passées près de Jupiter et de Saturne. Elles sont allées au-delà de toutes les planètes.','{}'::text[],timestamptz '2026-01-01' + interval '360 seconds'),
 (5,E'Sciences : la Lune',E'Le 20 juillet 1969, deux astronautes sont arrivés sur la Lune. Neil Armstrong est descendu le premier. Ils sont restés dehors plus de deux heures.','{}'::text[],timestamptz '2026-01-01' + interval '361 seconds'),
 (5,E'Sciences : le corps humain',E'Après la course, les élèves sont rentrés en classe essoufflés. Leur cœur battait vite. Peu à peu, ils se sont calmés et leur respiration a ralenti.','{}'::text[],timestamptz '2026-01-01' + interval '362 seconds'),
 (5,E'Sciences : l’alimentation',E'Ce midi, les élèves sont allés à la cantine. Ils se sont installés autour des tables. Ils sont repartis en classe rassasiés et prêts à travailler.','{}'::text[],timestamptz '2026-01-01' + interval '363 seconds'),
 (5,E'Sciences : les plantes',E'Nous avons planté des graines de tournesol au printemps. De petites pousses sont sorties du sol. Pendant l’été, les tiges sont montées plus haut que nous.','{}'::text[],timestamptz '2026-01-01' + interval '364 seconds'),
 (5,E'Sciences : les chaînes alimentaires',E'Les têtards sont nés au printemps dans la mare. Ils sont devenus de petites grenouilles. Quand le héron est arrivé, elles sont restées cachées sous les feuilles.','{}'::text[],timestamptz '2026-01-01' + interval '365 seconds'),
 (5,E'Sciences : la faune de la forêt',E'Les élèves sont partis en forêt avec un guide. Une biche est apparue au bord du chemin. Puis elle est repartie en courant.','{}'::text[],timestamptz '2026-01-01' + interval '366 seconds'),
 (5,E'Sciences : les arbres',E'Le vieux chêne est né d’un simple gland. Ses racines sont descendues profondément dans le sol. Beaucoup d’animaux sont venus vivre dans ses branches.','{}'::text[],timestamptz '2026-01-01' + interval '367 seconds'),
 (5,E'Sciences : la classification des animaux',E'Les élèves sont allés au muséum. Ils sont entrés dans la salle des animaux. Ils ont été surpris d’apprendre que la baleine est un mammifère.','{}'::text[],timestamptz '2026-01-01' + interval '368 seconds'),
 (5,E'Sciences : la naissance des animaux',E'La chatte de Lina a eu trois chatons. Les petits sont nés les yeux fermés. Ils sont restés près de leur mère pour téter.','{}'::text[],timestamptz '2026-01-01' + interval '369 seconds'),
 (5,E'Sciences : les abeilles et les fleurs',E'Les abeilles sont sorties de la ruche. Elles sont allées butiner les fleurs des pommiers. Grâce à elles, les fleurs sont devenues des pommes.','{}'::text[],timestamptz '2026-01-01' + interval '370 seconds'),
 (5,E'Sciences : la mare, un milieu de vie',E'Au printemps, les grenouilles sont revenues dans la mare. Des têtards sont nés quelques jours plus tard. Ils sont devenus de petites grenouilles.','{}'::text[],timestamptz '2026-01-01' + interval '371 seconds'),
 (5,E'Sciences : les animaux en hiver',E'À l’automne, les hirondelles se sont rassemblées sur les fils. Un matin, elles sont parties vers l’Afrique. Les marmottes sont entrées dans leur terrier.','{}'::text[],timestamptz '2026-01-01' + interval '372 seconds'),
 (5,E'Sciences : le cerveau',E'Hugo a vu le ballon arriver vers lui. Son cerveau a envoyé un ordre aux muscles des jambes. Hugo est allé vers le ballon et il a marqué un but.','{}'::text[],timestamptz '2026-01-01' + interval '373 seconds'),
 (5,E'Sciences : les cinq sens',E'Les élèves sont entrés dans une salle remplie d’illusions. Ils se sont arrêtés devant un dessin qui semblait bouger. Ils sont restés longtemps à l’observer.','{}'::text[],timestamptz '2026-01-01' + interval '374 seconds'),
 (5,E'Sciences : grandir',E'Ma grande cousine est entrée dans la puberté. Elle est devenue plus grande que sa mère. Il est normal de changer à son rythme.','{}'::text[],timestamptz '2026-01-01' + interval '375 seconds'),
 (5,E'Sciences : le sommeil',E'Hier soir, les enfants se sont couchés tôt. Ils se sont endormis rapidement. Ce matin, ils sont arrivés à l’école reposés.','{}'::text[],timestamptz '2026-01-01' + interval '376 seconds'),
 (5,E'Sciences : les robots et la programmation',E'Les élèves sont arrivés dans la salle informatique. Ils se sont installés par groupes. Après plusieurs essais, leurs robots sont sortis du labyrinthe.','{}'::text[],timestamptz '2026-01-01' + interval '377 seconds'),
 (5,E'Peintres : Léonard de Vinci',E'Léonard de Vinci est né en Italie en 1452. Il est devenu peintre, ingénieur et savant. À la fin de sa vie, il est venu en France.','{}'::text[],timestamptz '2026-01-01' + interval '378 seconds'),
 (5,E'Peintres : Claude Monet',E'Claude Monet est né à Paris en 1840. Plus tard, il s’est installé à Giverny. Il est resté des années à peindre les nymphéas de son jardin.','{}'::text[],timestamptz '2026-01-01' + interval '379 seconds'),
 (5,E'Peintres : Vincent Van Gogh',E'Van Gogh est arrivé à Arles en 1888. Paul Gauguin est venu le rejoindre. Les deux peintres se sont disputés et Gauguin est reparti.','{}'::text[],timestamptz '2026-01-01' + interval '380 seconds'),
 (5,E'Peintres : Pablo Picasso',E'Pablo Picasso est né en Espagne en 1881. À dix-neuf ans, il est venu à Paris. Il s’est installé à Montmartre avec d’autres artistes.','{}'::text[],timestamptz '2026-01-01' + interval '381 seconds'),
 (5,E'Peintres : Henri Matisse',E'Henri Matisse est né dans le nord de la France. Un jour, il est resté malade au lit. Sa mère lui a donné une boîte de couleurs et il s’est mis à peindre.','{}'::text[],timestamptz '2026-01-01' + interval '382 seconds'),
 (5,E'Arts : la grotte de Lascaux',E'Les hommes préhistoriques sont entrés dans la grotte avec des lampes. Les peintures sont restées cachées pendant des milliers d’années. Une copie a été créée pour les visiteurs.','{}'::text[],timestamptz '2026-01-01' + interval '383 seconds'),
 (5,E'Peintres : Paul Cézanne',E'Cézanne est monté à Paris pour devenir peintre. Ses tableaux ont été refusés. Déçu, il est retourné en Provence.','{}'::text[],timestamptz '2026-01-01' + interval '384 seconds'),
 (5,E'Arts : le musée du Louvre',E'Les élèves sont allés au musée du Louvre. Ils sont entrés par la pyramide de verre. Ils sont ressortis émerveillés par la Joconde.','{}'::text[],timestamptz '2026-01-01' + interval '385 seconds'),
 (5,E'Compositeurs : Mozart',E'Mozart est né à Salzbourg en 1756. Avec son père et sa sœur, il est parti en tournée. Ils sont allés à Vienne, à Paris et à Londres.','{}'::text[],timestamptz '2026-01-01' + interval '386 seconds'),
 (5,E'Compositeurs : Vivaldi',E'Vivaldi est né à Venise en 1678. Il est devenu prêtre, mais il s’est consacré à la musique. À la fin de sa vie, il est parti à Vienne.','{}'::text[],timestamptz '2026-01-01' + interval '387 seconds'),
 (5,E'Compositeurs : Beethoven',E'Beethoven est né à Bonn en 1770. Jeune, il est allé à Vienne pour étudier la musique. Il y est resté toute sa vie.','{}'::text[],timestamptz '2026-01-01' + interval '388 seconds'),
 (5,E'Compositeurs : Bach',E'Jean-Sébastien Bach est né en Allemagne en 1685. Jeune, il est allé à pied jusqu’à Lübeck. Il est resté plusieurs mois pour écouter un célèbre organiste.','{}'::text[],timestamptz '2026-01-01' + interval '389 seconds'),
 (5,E'Compositeurs : Saint-Saëns',E'Saint-Saëns est né à Paris en 1835. Il est devenu organiste à l’église de la Madeleine. Il est allé plusieurs fois en Algérie et en Égypte.','{}'::text[],timestamptz '2026-01-01' + interval '390 seconds'),
 (5,E'Compositeurs : Prokofiev',E'Pierre est sorti dans le pré. Le loup est arrivé de la forêt. Le chat est monté dans l’arbre et le canard a été avalé.','{}'::text[],timestamptz '2026-01-01' + interval '391 seconds'),
 (5,E'Compositeurs : Debussy',E'Claude Debussy est né en 1862. Il est entré au Conservatoire de Paris à dix ans. Il est devenu un grand compositeur.','{}'::text[],timestamptz '2026-01-01' + interval '392 seconds'),
 (5,E'Musique : l’orchestre',E'Les musiciens sont arrivés une heure avant le concert. Ils se sont installés sur la scène. Puis la cheffe d’orchestre est entrée.','{}'::text[],timestamptz '2026-01-01' + interval '393 seconds'),
 (5,E'Littérature : La Fontaine',E'La cigale a chanté tout l’été. Quand l’hiver est arrivé, elle est allée chez la fourmi. Elle est repartie le ventre vide.','{}'::text[],timestamptz '2026-01-01' + interval '394 seconds'),
 (5,E'Littérature : Charles Perrault',E'Cendrillon est restée seule à la maison. Sa marraine la fée est apparue. À minuit, Cendrillon est repartie en courant.','{}'::text[],timestamptz '2026-01-01' + interval '395 seconds'),
 (5,E'Littérature : Jules Verne',E'Phileas Fogg est parti de Londres avec Passepartout. Ils sont passés par l’Inde et le Japon. Ils sont rentrés au bout de quatre-vingts jours.','{}'::text[],timestamptz '2026-01-01' + interval '396 seconds'),
 (5,E'Littérature : la bibliothèque',E'Léa est allée à la médiathèque avec sa grand-mère. Elles sont restées tout l’après-midi. Elles sont rentrées avec un sac rempli de livres.','{}'::text[],timestamptz '2026-01-01' + interval '397 seconds'),
 (5,E'EMC : les symboles de la République',E'Marianne est devenue le symbole de la République. La Marseillaise a été composée en 1792. Elle est devenue l’hymne national.','{}'::text[],timestamptz '2026-01-01' + interval '398 seconds'),
 (5,E'Sport : les Jeux olympiques',E'Les Jeux olympiques modernes sont nés en 1896 à Athènes. Les athlètes du monde entier sont venus participer. En 2024, les Jeux sont revenus à Paris.','{}'::text[],timestamptz '2026-01-01' + interval '399 seconds'),
 (5,E'EMC : le recyclage',E'Les bouteilles sont arrivées au centre de tri. Puis elles sont parties à l’usine. Le plastique est devenu de petits granulés.','{}'::text[],timestamptz '2026-01-01' + interval '400 seconds'),
 (5,E'EMC : les droits de l’enfant',E'Le 20 novembre 1989, les pays de l’ONU se sont réunis. Ils ont adopté la Convention internationale des droits de l’enfant. Presque tous les pays l’ont ratifiée.','{}'::text[],timestamptz '2026-01-01' + interval '401 seconds'),
 (5,E'EMC : la laïcité',E'Les élèves sont arrivés de quartiers différents. Ils sont devenus amis malgré leurs croyances différentes. Ensemble, ils sont allés à la fête de l’école.','{}'::text[],timestamptz '2026-01-01' + interval '402 seconds'),
 (5,E'EMC : l’égalité filles-garçons',E'Marie Curie est née en Pologne en 1867. Elle est venue étudier à Paris. Elle est devenue la première femme à recevoir le prix Nobel.','{}'::text[],timestamptz '2026-01-01' + interval '403 seconds'),
 (5,E'EMC : le harcèlement',E'Les moqueries ont commencé à la rentrée. Tom est resté seul pendant des semaines. Ses camarades sont enfin allés parler à la directrice.','{}'::text[],timestamptz '2026-01-01' + interval '404 seconds'),
 (5,E'EMC : les élections',E'Les habitants sont venus voter à la mairie. Ils sont entrés dans l’isoloir un par un. Le soir, ils sont restés pour assister au dépouillement.','{}'::text[],timestamptz '2026-01-01' + interval '405 seconds'),
 (5,E'Sport : le handisport',E'Les athlètes paralympiques sont arrivés au stade en 2024. Ils sont entrés sous les applaudissements. Plusieurs nageurs français sont montés sur le podium.','{}'::text[],timestamptz '2026-01-01' + interval '406 seconds'),
 (5,E'Sport : le Tour de France',E'Les coureurs sont partis de Lille ce matin. Ils sont passés par des routes pavées. Le soir, le vainqueur de l’étape est monté sur le podium.','{}'::text[],timestamptz '2026-01-01' + interval '407 seconds'),
 (6,E'Histoire : les Gaulois',E'Le soir, le vieux druide rassembla les enfants autour du feu. « Savez-vous pourquoi nous cueillons le gui ? » demanda-t-il. Les enfants, fascinés, secouèrent la tête en silence.','{}'::text[],timestamptz '2026-01-01' + interval '408 seconds'),
 (6,E'Histoire : Alésia',E'Autour d’Alésia, les Romains avaient creusé des fossés profonds. « Combien de temps tiendrons-nous encore ? » demanda un jeune guerrier épuisé. Vercingétorix, le regard sombre, ne répondit pas.','{}'::text[],timestamptz '2026-01-01' + interval '409 seconds'),
 (6,E'Histoire : la Gaule romaine',E'Marcus admirait l’aqueduc qui traversait la vallée. « Comment l’eau peut-elle arriver jusqu’à la ville ? » demanda-t-il à son père. Celui-ci lui expliqua qu’une pente très légère faisait couler l’eau sans effort.','{}'::text[],timestamptz '2026-01-01' + interval '410 seconds'),
 (6,E'Histoire : Clovis',E'Un soldat brisa d’un coup de hache le vase que Clovis réclamait. « Tu n’auras que ce que le sort te donnera ! » s’écria-t-il. Un an plus tard, le roi se vengea de cet affront.','{}'::text[],timestamptz '2026-01-01' + interval '411 seconds'),
 (6,E'Histoire : Charlemagne',E'Un jour, l’empereur entra sans prévenir dans l’école du palais. « Les fils de nobles sont paresseux ! » s’exclama-t-il, furieux. Les jeunes nobles, honteux, baissèrent la tête.','{}'::text[],timestamptz '2026-01-01' + interval '412 seconds'),
 (6,E'Histoire : les châteaux forts',E'Du haut du donjon, le guetteur aperçut une troupe de cavaliers. « Levez le pont-levis et fermez les portes ! » ordonna le seigneur. Aussitôt, les soldats se précipitèrent vers les remparts.','{}'::text[],timestamptz '2026-01-01' + interval '413 seconds'),
 (6,E'Histoire : les chevaliers',E'Agenouillé devant son seigneur, Guillaume attendait, très ému. « Sois courageux et loyal », lui dit le seigneur en posant l’épée sur son épaule. Le nouveau chevalier se releva fièrement.','{}'::text[],timestamptz '2026-01-01' + interval '414 seconds'),
 (6,E'Histoire : les cathédrales',E'L’apprenti regardait le maître sculpter une gargouille. « À quoi sert cette drôle de bête ? » demanda-t-il. Le maître lui expliqua qu’elle évacuait l’eau de pluie loin des murs.','{}'::text[],timestamptz '2026-01-01' + interval '415 seconds'),
 (6,E'Histoire : Jeanne d’Arc',E'À Chinon, le futur roi s’était caché parmi ses courtisans. « Gentil dauphin, je suis venue vous aider », dit Jeanne en allant droit vers lui. Stupéfait, Charles accepta de lui confier une armée.','{}'::text[],timestamptz '2026-01-01' + interval '416 seconds'),
 (6,E'Histoire : la Renaissance',E'Au Clos Lucé, le vieux Léonard montrait ses dessins au roi. « Un jour, les hommes voleront comme les oiseaux », affirma-t-il. François Ier l’écoutait, émerveillé par tant d’idées.','{}'::text[],timestamptz '2026-01-01' + interval '417 seconds'),
 (6,E'Géographie : les fleuves',E'Sur la péniche, le marinier déplia une carte du Rhône. « Où ce fleuve se termine-t-il ? » demanda Tom, curieux. Le marinier lui montra la Camargue, où le Rhône se jette dans la Méditerranée.','{}'::text[],timestamptz '2026-01-01' + interval '418 seconds'),
 (6,E'Géographie : les montagnes',E'Au sommet du puy de Dôme, le guide désigna les anciens volcans. « Peuvent-ils encore entrer en éruption ? » s’inquiéta une élève. Le guide la rassura : ils dorment depuis des milliers d’années.','{}'::text[],timestamptz '2026-01-01' + interval '419 seconds'),
 (6,E'Géographie : le littoral',E'Le gardien ouvrit la lourde porte du phare. « Êtes-vous prêts à grimper deux cents marches ? » demanda-t-il en souriant. Essoufflés, les enfants arrivèrent enfin près de la lanterne.','{}'::text[],timestamptz '2026-01-01' + interval '420 seconds'),
 (6,E'Géographie : Paris',E'Arrivée au premier étage de la tour Eiffel, Inès se pencha vers son grand-père. « Combien mesure-t-elle ? » demanda-t-elle. Il répondit qu’elle mesurait environ trois cent trente mètres.','{}'::text[],timestamptz '2026-01-01' + interval '421 seconds'),
 (6,E'Géographie : la ville',E'Le maire réunit le conseil municipal des enfants. « Que voudriez-vous changer dans notre ville ? » leur demanda-t-il. Une fillette proposa de créer des pistes cyclables près de l’école.','{}'::text[],timestamptz '2026-01-01' + interval '422 seconds'),
 (6,E'Géographie : la campagne',E'Dans l’étable, la fermière montrait la traite aux enfants. « Que devient tout ce lait ? » demanda Hugo. Elle expliqua qu’un camion l’emportait chaque matin vers la laiterie.','{}'::text[],timestamptz '2026-01-01' + interval '423 seconds'),
 (6,E'Géographie : les transports',E'Sur le quai, Lina regardait le panneau des départs. « Combien de temps durera le voyage ? » demanda-t-elle à sa mère. Celle-ci répondit qu’elles arriveraient à Bordeaux pour le déjeuner.','{}'::text[],timestamptz '2026-01-01' + interval '424 seconds'),
 (6,E'Géographie : l’outre-mer',E'À l’aéroport de Pointe-à-Pitre, Mamie serra ses petits-enfants dans ses bras. « Bienvenue en Guadeloupe ! » s’écria-t-elle, folle de joie. Le lendemain, elle les emmena voir la Soufrière, un volcan encore actif.','{}'::text[],timestamptz '2026-01-01' + interval '425 seconds'),
 (6,E'Sciences : les états de l’eau',E'Le maître posa une casserole d’eau sur le réchaud. « À quelle température l’eau va-t-elle bouillir ? » demanda-t-il. Après avoir réfléchi, les élèves répondirent qu’elle bouillirait à cent degrés.','{}'::text[],timestamptz '2026-01-01' + interval '426 seconds'),
 (6,E'Sciences : le cycle de l’eau',E'Pendant la classe de découverte, la guide montra une source aux élèves. « D’où vient cette eau ? » demanda-t-elle. Noah expliqua que la pluie s’infiltrait dans le sol avant de ressortir ici.','{}'::text[],timestamptz '2026-01-01' + interval '427 seconds'),
 (6,E'Sciences : le système solaire',E'Au planétarium, des milliers d’étoiles apparurent sur le dôme. « Un jour, des hommes iront-ils sur Mars ? » demanda un élève. L’animatrice répondit que le voyage durerait plusieurs mois.','{}'::text[],timestamptz '2026-01-01' + interval '428 seconds'),
 (6,E'Sciences : la Lune',E'Papi installa sa lunette dans le jardin pour observer la Lune. « On dirait des trous ! » s’exclama Emma. Papi lui expliqua que ces cratères avaient été creusés par des météorites.','{}'::text[],timestamptz '2026-01-01' + interval '429 seconds'),
 (6,E'Sciences : le corps humain',E'L’infirmière écouta le cœur de Malo avec son stéthoscope. « Pourquoi bat-il tout le temps ? » demanda le garçon. Elle lui expliqua que le cœur était une pompe qui envoyait le sang dans tout le corps.','{}'::text[],timestamptz '2026-01-01' + interval '430 seconds'),
 (6,E'Sciences : l’alimentation',E'Au marché, Jules voulut acheter des fraises. « Ce n’est pas la saison des fraises en décembre », lui fit remarquer son père. Ils choisirent plutôt des pommes, des poireaux et des clémentines.','{}'::text[],timestamptz '2026-01-01' + interval '431 seconds'),
 (6,E'Sciences : les plantes',E'Dans le potager, une abeille se posa sur une fleur. « Regardez, elle transporte du pollen ! » s’écria Léna. La maîtresse expliqua que, grâce au pollen, la fleur deviendrait un fruit.','{}'::text[],timestamptz '2026-01-01' + interval '432 seconds'),
 (6,E'Sciences : les chaînes alimentaires',E'Le garde forestier montra des empreintes dans la neige. « Le renard va-t-il attraper le lièvre ? » demanda Lou, inquiète. Le garde répondit que chaque animal devait se nourrir pour survivre.','{}'::text[],timestamptz '2026-01-01' + interval '433 seconds'),
 (6,E'Sciences : la faune de la forêt',E'Le garde forestier montra des trous dans un vieux tronc. « Qui a pu les faire ? » demanda-t-il aux enfants. Jade devina qu’un pic vert avait frappé l’écorce pour trouver des insectes.','{}'::text[],timestamptz '2026-01-01' + interval '434 seconds'),
 (6,E'Sciences : les arbres',E'Mamie montra à Lucas un arbre immense. « Sais-tu quel âge il a ? » lui demanda-t-elle. Elle lui expliqua qu’on comptait les cernes du tronc pour connaître l’âge d’un arbre.','{}'::text[],timestamptz '2026-01-01' + interval '435 seconds'),
 (6,E'Sciences : la classification des animaux',E'Au muséum, Tom s’arrêta devant le squelette d’une baleine. « Est-ce un poisson géant ? » demanda-t-il. La guide répondit que la baleine respirait de l’air et allaitait son petit, comme tous les mammifères.','{}'::text[],timestamptz '2026-01-01' + interval '436 seconds'),
 (6,E'Sciences : la naissance des animaux',E'Toute la classe entourait la couveuse. « Regardez, l’œuf bouge ! » s’écria Maya. Enfin, un petit poussin mouillé sortit de sa coquille et poussa un faible cri.','{}'::text[],timestamptz '2026-01-01' + interval '437 seconds'),
 (6,E'Sciences : les abeilles et les fleurs',E'L’apiculteur sortit un cadre couvert d’abeilles. « Où se cache la reine ? » demanda Sami, fasciné. L’apiculteur lui montra la reine, plus grande que les autres, qui peut pondre deux mille œufs par jour.','{}'::text[],timestamptz '2026-01-01' + interval '438 seconds'),
 (6,E'Sciences : la mare, un milieu de vie',E'Chloé observait l’eau de la mare avec une loupe. « Des petites bêtes marchent sur l’eau ! » s’exclama-t-elle. L’animateur lui expliqua que c’étaient des gerris, dont les pattes ne s’enfoncent pas.','{}'::text[],timestamptz '2026-01-01' + interval '439 seconds'),
 (6,E'Sciences : les animaux en hiver',E'Nina remplissait la mangeoire de graines de tournesol. « Pourquoi les nourris-tu seulement en hiver ? » demanda-t-elle à son père. Il lui expliqua qu’en hiver, la nourriture était rare pour les oiseaux.','{}'::text[],timestamptz '2026-01-01' + interval '440 seconds'),
 (6,E'Sciences : le cerveau',E'La neurologue montra une maquette du cerveau aux élèves. « Où se trouve la mémoire ? » demanda Rayan. Elle répondit que plusieurs zones travaillaient ensemble pour se souvenir.','{}'::text[],timestamptz '2026-01-01' + interval '441 seconds'),
 (6,E'Sciences : les cinq sens',E'Le maître dessina deux traits identiques au tableau. « Lequel est le plus long ? » demanda-t-il aux élèves. Tous se trompèrent, car leur cerveau avait été dupé par une illusion.','{}'::text[],timestamptz '2026-01-01' + interval '442 seconds'),
 (6,E'Sciences : grandir',E'À la visite médicale, l’infirmière mesura Théo contre la toise. « Tu as pris six centimètres cette année ! » annonça-t-elle. Elle lui expliqua que chacun grandissait à son rythme et que c’était tout à fait normal.','{}'::text[],timestamptz '2026-01-01' + interval '443 seconds'),
 (6,E'Sciences : le sommeil',E'« Au lit, Sacha ! » appela sa mère. « Encore cinq minutes ! » supplia le garçon, les yeux fixés sur son écran. Sa mère lui expliqua qu’il serait fatigué le lendemain s’il ne dormait pas assez.','{}'::text[],timestamptz '2026-01-01' + interval '444 seconds'),
 (6,E'Sciences : les robots et la programmation',E'Le robot s’arrêta brusquement devant le mur. « Il ne tourne pas ! » s’écria Lila, déçue. Son camarade remarqua qu’ils avaient oublié un bloc dans le programme.','{}'::text[],timestamptz '2026-01-01' + interval '445 seconds'),
 (6,E'Peintres : Léonard de Vinci',E'Dans son atelier, Léonard observait un oiseau enfermé dans une cage. « Maître, pourquoi le regardez-vous si longtemps ? » demanda son élève. Léonard ouvrit la cage et laissa l’oiseau s’envoler.','{}'::text[],timestamptz '2026-01-01' + interval '446 seconds'),
 (6,E'Peintres : Claude Monet',E'Un matin de brume, Monet installa son chevalet face au port du Havre. « Pourquoi peignez-vous si vite ? » demanda un passant. Le peintre répondit qu’il voulait saisir la lumière avant qu’elle ne change.','{}'::text[],timestamptz '2026-01-01' + interval '447 seconds'),
 (6,E'Peintres : Vincent Van Gogh',E'Dans sa chambre d’Arles, Vincent écrivait une lettre à son frère. « Le jaune est une couleur si joyeuse ! » écrivit-il avec enthousiasme. Le lendemain, il partit peindre les champs de blé.','{}'::text[],timestamptz '2026-01-01' + interval '448 seconds'),
 (6,E'Peintres : Pablo Picasso',E'Un ami observait le nouveau tableau de Picasso, perplexe. « Pourquoi ce visage a-t-il un œil de face et l’autre de profil ? » demanda-t-il. Picasso répondit qu’il peignait ce qu’il pensait, pas seulement ce qu’il voyait.','{}'::text[],timestamptz '2026-01-01' + interval '449 seconds'),
 (6,E'Peintres : Henri Matisse',E'Assis dans son fauteuil, Matisse tenait de grands ciseaux. « Passez-moi la feuille bleue, s’il vous plaît », demanda-t-il à son assistante. Lentement, il découpa la forme d’une algue.','{}'::text[],timestamptz '2026-01-01' + interval '450 seconds'),
 (6,E'Arts : la grotte de Lascaux',E'À la lueur d’une lampe, le chef guida les enfants dans la grotte. « Pourrai-je peindre moi aussi ? » demanda un petit garçon. Le chef lui tendit un morceau d’ocre rouge.','{}'::text[],timestamptz '2026-01-01' + interval '451 seconds'),
 (6,E'Peintres : Paul Cézanne',E'Un jeune peintre rencontra Cézanne sur la colline. « Pourquoi peignez-vous toujours la même montagne ? » lui demanda-t-il. Cézanne répondit qu’elle n’était jamais la même, car la lumière changeait sans cesse.','{}'::text[],timestamptz '2026-01-01' + interval '452 seconds'),
 (6,E'Arts : le musée du Louvre',E'Devant la Joconde, Adam fit un pas de côté. « On dirait qu’elle me suit des yeux ! » s’exclama-t-il. Le guide sourit et lui parla du mystérieux sourire peint par Léonard de Vinci.','{}'::text[],timestamptz '2026-01-01' + interval '453 seconds'),
 (6,E'Compositeurs : Mozart',E'Le petit Mozart glissa sur le parquet du palais impérial. « Quand je serai grand, je vous épouserai », dit-il à la princesse qui l’aidait à se relever. Cette princesse deviendrait plus tard la reine Marie-Antoinette.','{}'::text[],timestamptz '2026-01-01' + interval '454 seconds'),
 (6,E'Compositeurs : Vivaldi',E'Vivaldi répétait avec les jeunes musiciennes de la Piété. « Pour le printemps, je veux entendre les oiseaux chanter », leur dit-il. Aussitôt, les violons imitèrent de joyeux gazouillis.','{}'::text[],timestamptz '2026-01-01' + interval '455 seconds'),
 (6,E'Compositeurs : Beethoven',E'À la fin de sa neuvième symphonie, Beethoven, devenu sourd, n’entendit pas les applaudissements. « Maître, retournez-vous », murmura une chanteuse. Il découvrit alors la salle debout, qui l’acclamait.','{}'::text[],timestamptz '2026-01-01' + interval '456 seconds'),
 (6,E'Compositeurs : Bach',E'Bach répétait avec les enfants de la chorale de Leipzig. « Maître, quand avez-vous écrit cette cantate ? » demanda un garçon. Bach répondit en souriant qu’il l’avait composée la semaine même.','{}'::text[],timestamptz '2026-01-01' + interval '457 seconds'),
 (6,E'Compositeurs : Saint-Saëns',E'Pour le mardi gras, Saint-Saëns joua sa fantaisie zoologique à quelques amis. « Promettez-moi de ne pas la publier de mon vivant », leur demanda-t-il. Le Carnaval des animaux ne fut publié qu’après sa mort.','{}'::text[],timestamptz '2026-01-01' + interval '458 seconds'),
 (6,E'Compositeurs : Prokofiev',E'Le narrateur s’avança devant l’orchestre. « Et voici le loup ! » annonça-t-il d’une voix grave. Au premier rang, une petite fille se cacha derrière son programme en entendant les cors.','{}'::text[],timestamptz '2026-01-01' + interval '459 seconds'),
 (6,E'Compositeurs : Debussy',E'Assis au piano, Debussy jouait une mélodie douce et mystérieuse. « Papa, qu’est-ce que tu joues ? » demanda sa fille Chouchou. Il lui répondit que ce morceau était pour elle et pour ses jouets.','{}'::text[],timestamptz '2026-01-01' + interval '460 seconds'),
 (6,E'Musique : l’orchestre',E'Le chef présenta un grand instrument en bois aux élèves. « Est-ce un violon géant ? » demanda une fillette. Il expliqua que c’était une contrebasse, la plus grave des cordes.','{}'::text[],timestamptz '2026-01-01' + interval '461 seconds'),
 (6,E'Littérature : La Fontaine',E'Maître Corbeau, sur un arbre perché, tenait en son bec un fromage. « Que vous êtes joli ! Que vous me semblez beau ! » lui dit le renard. Le corbeau ouvrit un large bec et laissa tomber sa proie.','{}'::text[],timestamptz '2026-01-01' + interval '462 seconds'),
 (6,E'Littérature : Charles Perrault',E'Le Petit Chaperon rouge frappa à la porte de sa mère-grand. « Tire la chevillette, la bobinette cherra », répondit le loup en adoucissant sa voix. La fillette tira la chevillette, et la porte s’ouvrit.','{}'::text[],timestamptz '2026-01-01' + interval '463 seconds'),
 (6,E'Littérature : Jules Verne',E'À bord du Nautilus, Aronnax admirait les fonds marins. « Comment votre sous-marin peut-il descendre si profond ? » demanda-t-il au capitaine Nemo. Celui-ci répondit que l’électricité lui donnait la lumière et le mouvement.','{}'::text[],timestamptz '2026-01-01' + interval '464 seconds'),
 (6,E'Littérature : la bibliothèque',E'Nathan cherchait un livre sur les dinosaures. « Peux-tu m’aider à le trouver ? » demanda-t-il à la bibliothécaire. Elle le conduisit vers le rayon des sciences, où il découvrit trois livres passionnants.','{}'::text[],timestamptz '2026-01-01' + interval '465 seconds'),
 (6,E'EMC : les symboles de la République',E'Pendant la cérémonie du 11 novembre, les élèves déposèrent une gerbe de fleurs. « Pourquoi faisons-nous cette cérémonie ? » chuchota Zoé. Sa maîtresse lui expliqua qu’on se souvenait des soldats morts pendant la Première Guerre mondiale.','{}'::text[],timestamptz '2026-01-01' + interval '466 seconds'),
 (6,E'Sport : les Jeux olympiques',E'Sur la ligne de départ, la sprinteuse se concentrait. « À vos marques ! Prêts ? » cria le juge. Elle franchit la ligne d’arrivée la première et leva les bras au ciel, folle de joie.','{}'::text[],timestamptz '2026-01-01' + interval '467 seconds'),
 (6,E'EMC : le recyclage',E'Au centre de tri, un élève montra une canette au responsable. « Que va-t-elle devenir ? » demanda-t-il. Le responsable expliqua que l’aluminium serait fondu pour fabriquer de nouvelles canettes.','{}'::text[],timestamptz '2026-01-01' + interval '468 seconds'),
 (6,E'EMC : les droits de l’enfant',E'Lors du conseil d’élèves, la directrice présenta une affiche sur les droits de l’enfant. « Quels droits connaissez-vous ? » demanda-t-elle. Inès répondit aussitôt que chaque enfant avait le droit d’aller à l’école.','{}'::text[],timestamptz '2026-01-01' + interval '469 seconds'),
 (6,E'EMC : la laïcité',E'Le jour de la rentrée, la directrice afficha la charte de la laïcité dans le couloir. « À quoi sert cette affiche ? » demanda Noé. Elle répondit qu’à l’école, chacun respectait les croyances des autres sans les imposer.','{}'::text[],timestamptz '2026-01-01' + interval '470 seconds'),
 (6,E'EMC : l’égalité filles-garçons',E'Au club de football, Jade enfila ses crampons. « Le football, ce n’est pas pour les filles ! » se moqua un garçon. Jade marqua trois buts, et le garçon ne dit plus rien.','{}'::text[],timestamptz '2026-01-01' + interval '471 seconds'),
 (6,E'EMC : le harcèlement',E'Dans la cour, Hugo vit trois garçons entourer un petit élève. « Laissez-le tranquille ! » cria-t-il en s’approchant. Les garçons s’éloignèrent, et le petit élève le remercia d’un sourire.','{}'::text[],timestamptz '2026-01-01' + interval '472 seconds'),
 (6,E'EMC : les élections',E'Les élèves de CM1 préparèrent l’élection du conseil des enfants. « Pourquoi devrais-je voter pour toi ? » demanda Lucas à une candidate. Elle lui répondit qu’elle voulait installer des bancs dans la cour.','{}'::text[],timestamptz '2026-01-01' + interval '473 seconds'),
 (6,E'Sport : le handisport',E'Sur la piste, Théo ajusta sa lame de course. « Tu crois que tu vas gagner ? » lui demanda un journaliste. Théo sourit et répondit qu’il courait d’abord pour le plaisir.','{}'::text[],timestamptz '2026-01-01' + interval '474 seconds'),
 (6,E'Sport : le Tour de France',E'Au sommet du col, les spectateurs attendaient depuis des heures. « Les voilà ! » s’écria un enfant en agitant son drapeau. Les coureurs passèrent devant lui dans un nuage de poussière.','{}'::text[],timestamptz '2026-01-01' + interval '475 seconds');
commit;


-- ===== tolerance_lexicale.sql =====
-- Passage de niveau : une seule erreur d'orthographe lexicale est tolérée par dictée.
-- Une dictée compte comme réussie si elle n'a aucune erreur, ou une seule erreur et que c'est une erreur lexicale ("lex").
-- (L'élève copie toujours ce mot 5 fois avant de continuer.)
-- À exécuter après niveau0.sql.

create or replace function app.reussie(err int, cats jsonb) returns boolean
language sql immutable set search_path = app, pg_temp as $$
  select err = 0 or (err = 1 and coalesce((cats->>'lex')::int, 0) = 1)
$$;
revoke all on function app.reussie(int, jsonb) from public, anon, authenticated;

create or replace function app.perfect_count(me text) returns int
language sql stable security definer set search_path = app, pg_temp as $$
  select count(distinct r.dictation_id)::int
    from app.results r join app.dictations d on d.id = r.dictation_id join app.accounts a on a.id = r.account_id
   where r.account_id = me and app.reussie(r.err, r.cats) and d.level = a.level and r.created_at >= a.level_since
     and not exists (select 1 from app.results r0
                      where r0.account_id = me and r0.dictation_id = r.dictation_id and r0.created_at < r.created_at)
$$;
revoke all on function app.perfect_count(text) from public, anon, authenticated;

create or replace function public.submit_result(tok uuid, did uuid, score int, err int, cats jsonb, miss text[], ans text default null) returns uuid
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve'); t text; rid uuid; since timestamptz;
begin
  select title into t from app.dictations where id = did;
  if t is null then raise exception 'dictee_inconnue'; end if;
  select second_since into since from app.accounts where id = me;
  -- Une dictée ne se fait qu'une seule fois, sauf pendant une seconde chance
  if exists (select 1 from app.results where account_id = me and dictation_id = did)
     and not exists (select 1 from app.second_list(me, since) s where s.did = submit_result.did and not s.redone) then
    raise exception 'deja_faite';
  end if;
  insert into app.results(account_id, dictation_id, dictation_title, score, err, cats, miss, ans)
    values (me, did, t, greatest(0, least(100, score)), greatest(0, err), coalesce(cats, '{}'), coalesce(miss[1:60], '{}'), left(ans, 3000))
    returning id into rid;
  if since is not null and not exists (select 1 from app.second_list(me, since) s where not s.redone) then
    update app.accounts set second_since = null where id = me;
  end if;
  if app.reussie(err, cats) and app.perfect_count(me) >= 5 then
    update app.accounts set level = level + 1, level_since = now(), second_since = null where id = me and level between 1 and 5; -- le niveau 0 est choisi par l'enseignant : pas de passage automatique
  end if;
  return rid;
end $$;

-- ===== voix.sql =====
-- Dictées lues avec la voix de l'enseignant
-- Chaque dictée est enregistrée morceau par morceau (une phrase, ou un groupe nominal aux niveaux 0 et 1),
-- dans le même découpage que la lecture de l'application.
-- Un enregistrement n'est entendu par les élèves qu'une fois validé par l'enseignant ; sinon, la voix de synthèse lit la dictée.
-- À exécuter après tolerance_lexicale.sql.

create table if not exists app.recordings(
  dictation_id uuid primary key references app.dictations(id) on delete cascade,
  parts int not null check (parts between 1 and 30),
  validated boolean not null default false,
  updated_at timestamptz not null default now()
);
create table if not exists app.audio(
  dictation_id uuid not null references app.recordings(dictation_id) on delete cascade,
  part int not null check (part >= 0),
  mime text not null check (length(mime) <= 60),
  data bytea not null,
  primary key (dictation_id, part)
);
alter table app.recordings enable row level security;
alter table app.audio enable row level security;

-- Enregistre un morceau (l'enregistrement redevient « à valider »)
create or replace function public.save_audio(tok uuid, did uuid, part int, total int, mime text, b64 text) returns void
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  if total not between 1 and 30 or part not between 0 and total - 1 or length(coalesce(b64, '')) not between 10 and 2000000
     or mime !~ '^audio/[a-z0-9.+-]+(;\s*codecs=[a-z0-9.,+-]+)?$' then
    raise exception 'valeurs_invalides';
  end if;
  if not exists (select 1 from app.dictations where id = did) then raise exception 'dictee_inconnue'; end if;
  insert into app.recordings(dictation_id, parts, validated, updated_at) values (did, total, false, now())
    on conflict on constraint recordings_pkey do update set parts = excluded.parts, validated = false, updated_at = now();
  delete from app.audio a where a.dictation_id = did and a.part >= total;
  insert into app.audio(dictation_id, part, mime, data) values (did, part, mime, decode(b64, 'base64'))
    on conflict on constraint audio_pkey do update set mime = excluded.mime, data = excluded.data;
end $$;

-- Récupère un enregistrement complet : l'enseignant les voit tous, un élève seulement ceux qui sont validés
create or replace function public.get_audio(tok uuid, did uuid) returns jsonb
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok); r app.recordings;
begin
  select * into r from app.recordings where dictation_id = did;
  if r.dictation_id is null then return null; end if;
  if not r.validated and (select role from app.accounts where id = me) <> 'enseignant' then return null; end if;
  if (select count(*) from app.audio where dictation_id = did) <> r.parts then return null; end if;
  return jsonb_build_object('validated', r.validated, 'parts',
    (select jsonb_agg(jsonb_build_object('m', mime, 'b', encode(data, 'base64')) order by part) from app.audio where dictation_id = did));
end $$;

-- État des enregistrements, pour le tableau de bord de l'enseignant
create or replace function public.audio_list(tok uuid) returns jsonb
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  return coalesce((select jsonb_object_agg(r.dictation_id, jsonb_build_object('parts', r.parts, 'ok', r.validated,
            'complet', (select count(*) from app.audio a where a.dictation_id = r.dictation_id) = r.parts))
    from app.recordings r), '{}');
end $$;

-- Valider (ok = true) ou supprimer (ok = false) l'enregistrement d'une dictée
create or replace function public.set_audio_status(tok uuid, did uuid, ok boolean) returns void
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  if ok then
    if (select count(*) from app.audio where dictation_id = did) <> coalesce((select parts from app.recordings where dictation_id = did), -1) then
      raise exception 'enregistrement_incomplet';
    end if;
    update app.recordings set validated = true, updated_at = now() where dictation_id = did;
  else
    delete from app.recordings where dictation_id = did;
  end if;
end $$;

revoke execute on function public.save_audio(uuid, uuid, int, int, text, text) from public, authenticated;
revoke execute on function public.get_audio(uuid, uuid) from public, authenticated;
revoke execute on function public.audio_list(uuid) from public, authenticated;
revoke execute on function public.set_audio_status(uuid, uuid, boolean) from public, authenticated;
grant execute on function public.save_audio(uuid, uuid, int, int, text, text) to anon;
grant execute on function public.get_audio(uuid, uuid) to anon;
grant execute on function public.audio_list(uuid) to anon;
grant execute on function public.set_audio_status(uuid, uuid, boolean) to anon;

