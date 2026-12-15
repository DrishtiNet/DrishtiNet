//! [INPUT]: Uses the native BYOK broker and the fixed provider identities registered in Tauri.
//! [OUTPUT]: Exposes separate commands for fixed external providers with the same safe wire shapes.
//! [POS]: Maps each IPC command to exactly one owned provider without accepting renderer-supplied destinations or credentials.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use tauri::{State, WebviewWindow};

use crate::gemini_broker::{self as broker, ExternalProviders, ProviderGeneration, ProviderStatus};

macro_rules! provider_commands {
    ($provider:ident, $status:ident, $configure:ident, $set:ident, $remove:ident,
     $check:ident, $select:ident, $generate:ident, $cancel:ident) => {
        #[tauri::command]
        pub(crate) async fn $status(
            window: WebviewWindow,
            providers: State<'_, ExternalProviders>,
        ) -> Result<ProviderStatus, &'static str> {
            broker::status(window, &providers.$provider).await
        }

        #[tauri::command]
        pub(crate) async fn $configure(
            window: WebviewWindow,
            providers: State<'_, ExternalProviders>,
            enabled: bool,
        ) -> Result<ProviderStatus, &'static str> {
            broker::configure(window, &providers.$provider, enabled).await
        }

        #[tauri::command]
        pub(crate) async fn $set(
            window: WebviewWindow,
            providers: State<'_, ExternalProviders>,
        ) -> Result<ProviderStatus, &'static str> {
            broker::change_credential(window, &providers.$provider, true).await
        }

        #[tauri::command]
        pub(crate) async fn $remove(
            window: WebviewWindow,
            providers: State<'_, ExternalProviders>,
        ) -> Result<ProviderStatus, &'static str> {
            broker::change_credential(window, &providers.$provider, false).await
        }

        #[tauri::command]
        pub(crate) async fn $check(
            window: WebviewWindow,
            providers: State<'_, ExternalProviders>,
        ) -> Result<ProviderStatus, &'static str> {
            broker::check(window, &providers.$provider).await
        }

        #[tauri::command]
        pub(crate) fn $select(
            providers: State<'_, ExternalProviders>,
            model: String,
        ) -> Result<ProviderStatus, &'static str> {
            broker::select_model(&providers.$provider, model)
        }

        #[tauri::command]
        pub(crate) async fn $generate(
            window: WebviewWindow,
            providers: State<'_, ExternalProviders>,
        ) -> Result<ProviderGeneration, &'static str> {
            broker::generate(window, &providers.$provider).await
        }

        #[tauri::command]
        pub(crate) fn $cancel(
            providers: State<'_, ExternalProviders>,
            request_id: String,
        ) -> Result<(), &'static str> {
            broker::cancel(&providers.$provider, request_id)
        }
    };
}

provider_commands!(
    gemini,
    ai_gemini_status,
    ai_gemini_configure,
    ai_gemini_set_credential,
    ai_gemini_remove_credential,
    ai_gemini_check,
    ai_gemini_select_model,
    ai_gemini_generate,
    ai_gemini_cancel
);

provider_commands!(
    openai,
    ai_openai_status,
    ai_openai_configure,
    ai_openai_set_credential,
    ai_openai_remove_credential,
    ai_openai_check,
    ai_openai_select_model,
    ai_openai_generate,
    ai_openai_cancel
);

provider_commands!(
    anthropic,
    ai_anthropic_status,
    ai_anthropic_configure,
    ai_anthropic_set_credential,
    ai_anthropic_remove_credential,
    ai_anthropic_check,
    ai_anthropic_select_model,
    ai_anthropic_generate,
    ai_anthropic_cancel
);

provider_commands!(
    groq,
    ai_groq_status,
    ai_groq_configure,
    ai_groq_set_credential,
    ai_groq_remove_credential,
    ai_groq_check,
    ai_groq_select_model,
    ai_groq_generate,
    ai_groq_cancel
);

provider_commands!(
    nvidia,
    ai_nvidia_status,
    ai_nvidia_configure,
    ai_nvidia_set_credential,
    ai_nvidia_remove_credential,
    ai_nvidia_check,
    ai_nvidia_select_model,
    ai_nvidia_generate,
    ai_nvidia_cancel
);

provider_commands!(
    custom,
    ai_custom_status,
    ai_custom_configure,
    ai_custom_set_credential,
    ai_custom_remove_credential,
    ai_custom_check,
    ai_custom_select_model,
    ai_custom_generate,
    ai_custom_cancel
);
