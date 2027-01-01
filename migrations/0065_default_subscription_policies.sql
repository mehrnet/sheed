-- Drop the legacy default user-agent rule list so the application-level
-- default policy takes effect. Custom admin rule lists are left untouched.
UPDATE subscription_page_settings
SET settings = settings - 'user_agent_rules'
WHERE settings->'user_agent_rules' = '[
    {"match": "v2rayN", "format": "base64"},
    {"match": "Hiddify", "format": "base64"},
    {"match": "Bamdad", "format": "hybrid"},
    {"match": "Happ", "format": "xray"},
    {"match": "Streisand", "format": "xray"},
    {"match": "Ktor", "format": "xray"},
    {"match": "Mozilla", "format": "html"}
]'::jsonb;
