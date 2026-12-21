do $$
begin
  if exists (
    select 1
    from public.community_profiles
    where username is not null
    group by lower(username)
    having count(*) > 1
  ) then
    raise exception 'Duplicate usernames exist; review and resolve them before applying this migration.';
  end if;
end
$$;

create unique index if not exists community_profiles_username_lower_key
  on public.community_profiles (lower(username));
