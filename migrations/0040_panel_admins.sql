-- Panel logins are either the single owner or admins with explicit scopes.
UPDATE panel_users
SET role = 'admin'
WHERE role NOT IN ('owner', 'admin');

-- Rename the panel-admin scopes introduced with the explicit permission model.
UPDATE panel_users
SET permissions = (
    SELECT COALESCE(
        jsonb_agg(
            to_jsonb(replace(scope, 'panel.users.', 'panel.admins.'))
            ORDER BY ordinality
        ),
        '[]'::jsonb
    )
    FROM jsonb_array_elements_text(permissions) WITH ORDINALITY AS entries(scope, ordinality)
)
WHERE permissions::text LIKE '%"panel.users.%';

ALTER TABLE panel_users
    ADD CONSTRAINT panel_users_role_check CHECK (role IN ('owner', 'admin'));
