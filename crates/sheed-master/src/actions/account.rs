//! Account and access action definitions.

use sheed_api::{ActionSpec, Confirm, DangerLevel, Field, FieldKind};

pub(super) fn specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "access.token.create",
            "Create API token",
            "Create a bearer token for the CLI or automation. It is shown once.",
            "account",
            vec!["auth.write".into()],
            vec![
                Field::new("name", "Token name", FieldKind::String).default_value("cli"),
                Field::new(
                    "expires_in_days",
                    "Expires in days (0 = never)",
                    FieldKind::Integer,
                )
                .default_value("90"),
            ],
        )
        .confirm(
            Confirm::new(
                "Create an API token?",
                "The raw token is displayed once. Store it securely.",
            )
            .confirm_label("Create token"),
        )
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "account.password.change",
            "Change password",
            "Update the password for the signed-in panel account.",
            "account",
            vec![],
            vec![
                Field::new("current_password", "Current password", FieldKind::Secret).required(),
                Field::new("new_password", "New password", FieldKind::Secret).required(),
            ],
        )
        .result("Password updated."),
        ActionSpec::new(
            "account.settings.get",
            "Read account settings",
            "Read the signed-in panel account's password change time and API tokens.",
            "account",
            vec![],
            vec![],
        )
        .safe()
        .result("Password change time and API tokens."),
        ActionSpec::new(
            "account.tokens.revoke",
            "Revoke API tokens",
            "Revoke one or more API tokens belonging to the signed-in panel account.",
            "account",
            vec!["auth.write".into()],
            vec![
                Field::new("token_ids", "API tokens", FieldKind::Json)
                    .required()
                    .description("JSON array of API token ids."),
            ],
        )
        .danger(DangerLevel::Warning)
        .result("Number of tokens revoked."),
        ActionSpec::new(
            "account.mfa.enroll",
            "Set up authenticator",
            "Create a pending TOTP secret for owner login. The secret is shown once.",
            "account",
            vec!["auth.write".into()],
            vec![],
        )
        .confirm(
            Confirm::new(
                "Set up an authenticator?",
                "Existing login sessions keep working. The next password login needs a six-digit code.",
            )
            .confirm_label("Create secret"),
        )
        .danger(DangerLevel::Warning)
        .result("Base32 secret and otpauth:// enrollment URL."),
        ActionSpec::new(
            "account.mfa.enable",
            "Enable authenticator",
            "Enable TOTP after verifying a code from the authenticator app.",
            "account",
            vec!["auth.write".into()],
            vec![Field::new("code", "Authenticator code", FieldKind::String).required()],
        )
        .confirm(
            Confirm::new(
                "Enable two-factor login?",
                "Future password logins will require the authenticator code.",
            )
            .confirm_label("Enable"),
        )
        .danger(DangerLevel::Warning)
        .result("TOTP enabled."),
        ActionSpec::new(
            "account.mfa.disable",
            "Disable authenticator",
            "Turn off TOTP after verifying a current authenticator code.",
            "account",
            vec!["auth.write".into()],
            vec![Field::new("code", "Authenticator code", FieldKind::String).required()],
        )
        .confirm(
            Confirm::new(
                "Disable two-factor login?",
                "Password-only login will be possible again.",
            )
            .confirm_label("Disable"),
        )
        .danger(DangerLevel::Danger)
        .result("TOTP disabled."),
    ]
}
