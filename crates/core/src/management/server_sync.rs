use super::{ManagementClient, ManagementError};
use sirinvpn_protocol::{
    ServerNameRequest, ServerShareId, ServerShareRequest, ServerSyncKeyRequest, ServerSyncSnapshot,
};

impl ManagementClient {
    pub async fn server_sync(&self) -> Result<ServerSyncSnapshot, ManagementError> {
        let response = self
            .client
            .get(format!("{}/v1/server-sync", self.base_url))
            .send()
            .await
            .map_err(|_| ManagementError::ConnectionFailed)?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(ManagementError::ServerSyncUnsupported);
        }
        self.decode(response).await
    }

    pub async fn publish_sync_key(
        &self,
        request: &ServerSyncKeyRequest,
    ) -> Result<(), ManagementError> {
        let response = self
            .client
            .put(format!("{}/v1/server-sync/key", self.base_url))
            .json(request)
            .send()
            .await
            .map_err(|_| ManagementError::ConnectionFailed)?;
        self.decode(response).await
    }

    pub async fn set_server_name(
        &self,
        request: &ServerNameRequest,
    ) -> Result<(), ManagementError> {
        let response = self
            .client
            .put(format!("{}/v1/server-sync/name", self.base_url))
            .json(request)
            .send()
            .await
            .map_err(|_| ManagementError::ConnectionFailed)?;
        self.decode(response).await
    }

    pub async fn share_server(&self, request: &ServerShareRequest) -> Result<(), ManagementError> {
        let response = self
            .client
            .post(format!("{}/v1/server-sync/shares", self.base_url))
            .json(request)
            .send()
            .await
            .map_err(|_| ManagementError::ConnectionFailed)?;
        self.decode(response).await
    }

    pub async fn delete_server_share(&self, id: ServerShareId) -> Result<(), ManagementError> {
        let response = self
            .client
            .delete(format!("{}/v1/server-sync/shares/{id}", self.base_url))
            .send()
            .await
            .map_err(|_| ManagementError::ConnectionFailed)?;
        self.decode(response).await
    }
}
