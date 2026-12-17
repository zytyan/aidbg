use super::*;
pub(super) fn version_warning(client: &str, server: Option<&str>) -> Option<&'static str> {
    match server {
        Some(server) if server != client => Some("The aidbg client and server builds differ."),
        None => {
            Some("The server did not report its version. Verified session recovery is unavailable.")
        }
        _ => None,
    }
}

pub(super) fn report_versions(data: &mut Value, version: Option<&str>) {
    data["client_version"] = serde_json::Value::from(aidbg::BUILD_VERSION);
    data["server_version"] = serde_json::Value::from(version);
    if let Some(warning) = version_warning(aidbg::BUILD_VERSION, version) {
        data["version_warning"] = serde_json::Value::from(warning);
    }
}

pub(super) async fn heartbeat(
    client: &Client,
    session: &AsciiMetadataValue,
    create_session: bool,
) -> std::result::Result<Option<String>, Status> {
    let mut request = Request::new(HeartbeatRequest {
        create_session: Some(create_session),
    });
    request
        .metadata_mut()
        .insert("aidbg-session", session.clone());
    let timeout = Duration::from_secs(2);
    request.set_timeout(timeout);
    let response = tokio::time::timeout(timeout, client.clone().heartbeat(request))
        .await
        .map_err(|_| Status::deadline_exceeded("Debugger heartbeat timed out"))??;
    Ok(response.into_inner().server_version)
}

impl Connection {
    pub(super) fn request<T>(&self, value: T) -> Request<T> {
        let mut request = Request::new(value);
        request
            .metadata_mut()
            .insert("aidbg-session", self.session.clone());

        if self.feed.is_some() {
            let id=tools::REQUEST.try_with(|r|r.call).ok().flatten().or_else(web::call_id).map_or_else(||"web".into(),|id|id.to_string());
            request.metadata_mut().insert("aidbg-call",id.parse().unwrap());
        }
        request
    }

    pub(super) async fn verify(&self, periodic: bool) -> std::result::Result<(), Status> {
        let mut health = self.health.lock().await;
        if *health == LinkHealth::Lost {
            return Err(Status::not_found(SESSION_LOST));
        }
        if *health == LinkHealth::Ready && !periodic {
            return Ok(());
        }
        if *health == LinkHealth::Verify && self.server_version.is_none() {
            *health = LinkHealth::Lost;
            return Err(Status::not_found(SESSION_LOST));
        }
        // tonic reconnects the underlying channel when the transport fails.
        // Probe with the same token before dispatching any further commands.
        let previous = *health;
        drop(health);
        let probe = heartbeat(&self.client, &self.session, false).await;
        let mut health = self.health.lock().await;
        if *health == LinkHealth::Lost {
            return Err(Status::not_found(SESSION_LOST));
        }
        if *health != previous && probe.is_ok() && *health == LinkHealth::Verify {
            return Err(Status::unavailable("session needs verification"));
        }
        let result = match probe {
            Ok(Some(_)) => {
                *health = LinkHealth::Ready;
                Ok(())
            }
            Ok(None) if self.server_version.is_none() => Ok(()),
            Ok(None) => {
                *health = LinkHealth::Lost;
                Err(Status::not_found(SESSION_LOST))
            }
            Err(issue) => {
                *health = if issue.code() == Code::NotFound {
                    LinkHealth::Lost
                } else {
                    LinkHealth::Verify
                };
                Err(issue)
            }
        };
        let updated = *health;
        drop(health);
        if updated!=previous && let Some(feed)=&self.feed {
            feed.log.data("link",json!({"session_id":feed.session,"ready":updated==LinkHealth::Ready,"lost":updated==LinkHealth::Lost}));
        }
        if let Some(hub) = &self.web {
            hub.on_health(updated);
        }
        result
    }

    pub(super) async fn transport_error(
        &self,
        issue: Status,
        dispatched: bool,
        tool: &str,
        structured: bool,
    ) -> CallToolResult {
        let failure = ClientError::rpc(issue, dispatched);
        self.observe(failure.code).await;
        if !structured {
            let mut text = failure.error;
            if tool == "status" {
                let server = self.server_version.as_deref();
                text.push_str(&format!(
                    "\naidbg client {}, server {}",
                    aidbg::BUILD_VERSION,
                    server.unwrap_or("unknown")
                ));
                if let Some(w) = version_warning(aidbg::BUILD_VERSION, server) {
                    text.push('\n');
                    text.push_str(w);
                }
            }
            return mcp_text::error(&text);
        }
        let mut data = serde_json::to_value(failure).expect("serializable error");
        if tool == "status" {
            report_versions(&mut data, self.server_version.as_deref());
        }
        mcp_text::local(mcp_text::document_error(data), tool, structured)
    }

    async fn observe(&self, code: Option<ClientErrorCode>) {
        let next = match code {
            Some(ClientErrorCode::SessionLost) => LinkHealth::Lost,
            Some(ClientErrorCode::TransportError) => LinkHealth::Verify,
            None => return,
        };
        let mut health = self.health.lock().await;
        if *health != LinkHealth::Lost {
            *health = next;
        }
        let updated = *health;
        drop(health);
        if updated!=LinkHealth::Ready && let Some(feed)=&self.feed {
            feed.log.data("link",json!({"session_id":feed.session,"ready":updated==LinkHealth::Ready,"lost":updated==LinkHealth::Lost}));
        }
        if let Some(hub) = &self.web {
            hub.on_health(updated);
        }
    }
}

impl Connection {
    pub(super) async fn submit_script(
        &self,
        mut request: RunScriptRequest,
    ) -> std::result::Result<tonic::Response<ToolReply>, Status> {
        use script_frame::Body;
        request.audit_check = self.feed.is_some();
        let mut frames = self.client.clone().script_run(self.request(request)).await
            .map_err(|err| if err.code() == Code::Unimplemented {
                Status::unimplemented("This server does not support server-side script checks. Use matching aidbg and aidbg-server builds.")
            } else { err })?
            .into_inner();
        while let Some(frame) = frames.message().await? {
            match frame.body {
                Some(Body::Reply(reply)) => return Ok(tonic::Response::new(*reply)),
                Some(Body::Audit(record)) => {
                    if let Some(feed) = &self.feed {
                        let call = tools::REQUEST.try_with(|r| r.call).ok().flatten().or_else(web::call_id);
                        feed.log.data("source", json!({"session_id":feed.session,"call":call,
                            "script":record.id,"src":record.src,"globals":record.globals}));
                        let result = serde_json::from_slice::<Value>(&record.result_json).ok();
                        feed.log.data("check", json!({"session_id":feed.session,"call":call,
                            "script":record.id,"result":result}));
                    }
                }
                None => return Err(Status::internal("empty script frame")),
            }
        }
        Err(Status::unavailable("script stream ended without a reply"))
    }
}
