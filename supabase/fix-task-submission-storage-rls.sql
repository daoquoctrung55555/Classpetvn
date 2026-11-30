-- ClassPet: fix student upload/view permissions for private submission files
create or replace function public.classpet_validate_submission_object(
  p_object_name text,
  p_require_submission boolean default false
) returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_parts text[];
  v_class_id uuid;
  v_task_id uuid;
  v_pet_id uuid;
  v_valid boolean;
begin
  v_parts := string_to_array(coalesce(p_object_name,''),'/');
  if array_length(v_parts,1) < 4
     or v_parts[1] !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
     or v_parts[2] !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
     or v_parts[3] !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
  then return false; end if;

  v_class_id := v_parts[1]::uuid;
  v_task_id := v_parts[2]::uuid;
  v_pet_id := v_parts[3]::uuid;

  select exists (
    select 1 from public.tasks t
    join public.pets p on p.id = v_pet_id
    join public.students st on st.id = p.student_id
    where t.id = v_task_id and t.class_id = v_class_id
      and st.class_id = v_class_id
  ) into v_valid;

  if not v_valid then return false; end if;

  if p_require_submission then
    return exists (
      select 1 from public.task_submissions sub
      where sub.file_path = p_object_name
        and sub.class_id = v_class_id
        and sub.task_id = v_task_id
        and sub.pet_id = v_pet_id
    );
  end if;
  return true;
end;
$$;

revoke all on function public.classpet_validate_submission_object(text,boolean) from public;
grant execute on function public.classpet_validate_submission_object(text,boolean) to anon, authenticated;

drop policy if exists "ClassPet student upload task files" on storage.objects;
create policy "ClassPet student upload task files"
on storage.objects for insert to anon, authenticated
with check (
  bucket_id = 'classpet-task-submissions'
  and public.classpet_validate_submission_object(storage.objects.name,false)
);

drop policy if exists "ClassPet students read submitted task files" on storage.objects;
create policy "ClassPet students read submitted task files"
on storage.objects for select to anon, authenticated
using (
  bucket_id = 'classpet-task-submissions'
  and public.classpet_validate_submission_object(storage.objects.name,true)
);


notify pgrst, 'reload schema';
