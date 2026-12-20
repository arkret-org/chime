use crate::PushRegistrationError;

// Persist the signed Event before sending. An interrupted write must retry
// the same timestamp, signature, request ID and CAS expectation. The provider
// token stays outside this slot and outside the signed Event.
#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushRouteState {
    id: String,
    revision: u64,
    request_id: Option<String>,
    event: Option<arkret_wire::Event>,
}

impl PushRouteState {
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn request_id(&self) -> Option<&str> {
        self.request_id.as_deref()
    }
    pub fn route_id(&self) -> Result<&str, PushRegistrationError> {
        if self.id.is_empty() {
            return Err(PushRegistrationError::MissingField("push_route"));
        }
        Ok(&self.id)
    }
    pub fn bind(&mut self, id: String) -> Result<(), PushRegistrationError> {
        if id.is_empty() || (!self.id.is_empty() && self.id != id) {
            return Err(Self::conflict());
        }
        self.id = id;
        Ok(())
    }
    pub fn pending(
        &self,
        request_id: Option<&str>,
        digest: &arkret_wire::Hash,
    ) -> Result<Option<&arkret_wire::Event>, PushRegistrationError> {
        let Some(event) = self.event.as_ref() else {
            return if self.request_id.is_none() {
                Ok(None)
            } else {
                Err(Self::conflict())
            };
        };
        if self.request_id() != request_id
            || event
                .payload
                .get("registration_intent_digest")
                .and_then(|v| v.as_str())
                != Some(digest.as_str())
        {
            return Err(Self::conflict());
        }
        Ok(Some(event))
    }
    pub fn stage(
        &mut self,
        event: arkret_wire::Event,
        request_id: Option<String>,
    ) -> Result<(), PushRegistrationError> {
        self.route_id()?;
        if self.event.is_some() || self.request_id.is_some() || self.revision == u64::MAX {
            return Err(Self::conflict());
        }
        self.event = Some(event);
        self.request_id = request_id;
        Ok(())
    }
    pub fn commit(&mut self) -> Result<(), PushRegistrationError> {
        if self.event.is_none() {
            return Err(Self::conflict());
        }
        self.revision = self.revision.checked_add(1).ok_or_else(Self::conflict)?;
        self.event = None;
        self.request_id = None;
        Ok(())
    }
    fn conflict() -> PushRegistrationError {
        PushRegistrationError::InvalidField {
            field: "push_route",
            reason: "registration does not match durable route state".into(),
        }
    }
}
