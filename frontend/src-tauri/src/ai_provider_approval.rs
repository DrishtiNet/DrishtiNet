//! [INPUT]: Uses the native consent decision, the prepared request binding, and a monotonic clock.
//! [OUTPUT]: Provides the request binding, one-use approval, and native admission errors.
//! [POS]: Binds native provider consent to one operation instance and its exact request before broker dispatch.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::time::{Duration, Instant};

const APPROVAL_TTL: Duration = Duration::from_secs(30);

#[derive(PartialEq, Eq)]
pub(crate) struct OsUserId(pub(crate) String);

#[derive(PartialEq, Eq)]
pub(crate) struct WorkspacePrincipal(pub(crate) String);

#[derive(PartialEq, Eq)]
pub(crate) struct ProviderSessionId(pub(crate) String);

#[derive(PartialEq, Eq)]
pub(crate) struct EngineGeneration(pub(crate) u64);

#[derive(PartialEq, Eq)]
pub(crate) struct ProviderConnectionId(pub(crate) String);

#[derive(PartialEq, Eq)]
pub(crate) struct ConnectionRevision(pub(crate) u64);

#[derive(PartialEq, Eq)]
pub(crate) struct CredentialRevision(pub(crate) u64);

#[derive(PartialEq, Eq)]
pub(crate) struct ProviderDestination {
    pub(crate) canonical_origin: String,
    pub(crate) operation_path: String,
}

#[derive(PartialEq, Eq)]
pub(crate) enum ProviderOperation {
    CheckConnection,
    #[cfg(test)]
    ListModels,
    RunInference,
}

#[derive(PartialEq, Eq)]
pub(crate) struct ProviderOperationId(pub(crate) String);

#[derive(PartialEq, Eq)]
pub(crate) struct ExactModelId(pub(crate) String);

#[derive(PartialEq, Eq)]
pub(crate) struct TemplateVersion(pub(crate) u32);

#[derive(PartialEq, Eq)]
pub(crate) struct SchemaVersion(pub(crate) u32);

/// The broker supplies the validated destination, trusted identities, and digest of the frozen request.
#[derive(PartialEq, Eq)]
pub(crate) struct ProviderRequestBinding {
    pub(crate) os_user: OsUserId,
    pub(crate) workspace_principal: WorkspacePrincipal,
    pub(crate) session_id: ProviderSessionId,
    pub(crate) engine_generation: EngineGeneration,
    pub(crate) connection_id: ProviderConnectionId,
    pub(crate) connection_revision: ConnectionRevision,
    pub(crate) credential_revision: Option<CredentialRevision>,
    pub(crate) destination: ProviderDestination,
    pub(crate) operation: ProviderOperation,
    pub(crate) operation_id: ProviderOperationId,
    pub(crate) exact_model: Option<ExactModelId>,
    pub(crate) template_version: TemplateVersion,
    pub(crate) schema_version: SchemaVersion,
    pub(crate) request_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProviderApprovalError {
    Expired,
    BindingMismatch,
}

impl ProviderApprovalError {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::Expired => "approval_expired",
            Self::BindingMismatch => "approval_binding_mismatch",
        }
    }
}

#[must_use]
pub(crate) struct ProviderApproval {
    binding: ProviderRequestBinding,
    expires_at: Instant,
}

impl ProviderApproval {
    /// Call only after the user accepts the preview in trusted native UI.
    pub(crate) fn grant_after_consent(binding: ProviderRequestBinding) -> Self {
        Self {
            binding,
            expires_at: Instant::now() + APPROVAL_TTL,
        }
    }

    /// Supply the dispatch binding built from live native authority and the current prepared request.
    /// Keep the returned deadline for subsequent broker checks within this dispatch.
    pub(crate) fn admit(
        self,
        current: &ProviderRequestBinding,
    ) -> Result<Instant, ProviderApprovalError> {
        if Instant::now() >= self.expires_at {
            return Err(ProviderApprovalError::Expired);
        }
        if &self.binding != current {
            return Err(ProviderApprovalError::BindingMismatch);
        }
        Ok(self.expires_at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(operation: ProviderOperation) -> ProviderRequestBinding {
        ProviderRequestBinding {
            os_user: OsUserId("fixture-user".into()),
            workspace_principal: WorkspacePrincipal("fixture-workspace".into()),
            session_id: ProviderSessionId("fixture-session".into()),
            engine_generation: EngineGeneration(1),
            connection_id: ProviderConnectionId("fixture-connection".into()),
            connection_revision: ConnectionRevision(1),
            credential_revision: None,
            destination: ProviderDestination {
                canonical_origin: "http://127.0.0.1:11434".into(),
                operation_path: "/api/chat".into(),
            },
            operation,
            operation_id: ProviderOperationId("fixture-operation".into()),
            exact_model: Some(ExactModelId("fixture:local".into())),
            template_version: TemplateVersion(1),
            schema_version: SchemaVersion(1),
            request_digest: [7; 32],
        }
    }

    #[test]
    fn rejects_an_identical_request_started_as_a_different_operation() {
        let approval =
            ProviderApproval::grant_after_consent(binding(ProviderOperation::RunInference));
        let mut live = binding(ProviderOperation::RunInference);
        live.operation_id = ProviderOperationId("another-operation".into());
        assert_eq!(
            approval.admit(&live),
            Err(ProviderApprovalError::BindingMismatch)
        );
    }

    #[test]
    fn admits_only_the_exact_current_binding() {
        let approval =
            ProviderApproval::grant_after_consent(binding(ProviderOperation::RunInference));
        assert!(approval
            .admit(&binding(ProviderOperation::RunInference))
            .is_ok());

        let mut live = binding(ProviderOperation::CheckConnection);
        let approval =
            ProviderApproval::grant_after_consent(binding(ProviderOperation::CheckConnection));
        live.engine_generation = EngineGeneration(2);
        assert_eq!(
            approval.admit(&live).unwrap_err().code(),
            "approval_binding_mismatch"
        );

        let mut live = binding(ProviderOperation::ListModels);
        let approval =
            ProviderApproval::grant_after_consent(binding(ProviderOperation::ListModels));
        live.request_digest = [1; 32];
        assert_eq!(
            approval.admit(&live),
            Err(ProviderApprovalError::BindingMismatch)
        );
    }

    #[test]
    fn rejects_expired_approval_against_an_unchanged_request() {
        let mut approval =
            ProviderApproval::grant_after_consent(binding(ProviderOperation::RunInference));
        approval.expires_at = Instant::now();
        assert_eq!(
            approval
                .admit(&binding(ProviderOperation::RunInference))
                .unwrap_err()
                .code(),
            "approval_expired"
        );
    }
}
