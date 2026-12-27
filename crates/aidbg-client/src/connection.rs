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
        c_protocol: aidbg_protocol::C_PROTOCOL,
    });
    request
        .metadata_mut()
        .insert("aidbg-session", session.clone());
    let timeout = Duration::from_secs(2);
    request.set_timeout(timeout);
    let response = tokio::time::timeout(timeout, client.clone().heartbeat(request))
        .await
        .map_err(|_| Status::deadline_exceeded("Debugger heartbeat timed out"))??;
    let response = response.into_inner();
    if response.c_protocol != aidbg_protocol::C_PROTOCOL {
        return Err(Status::failed_precondition("C scripting protocol mismatch. Upgrade the aidbg client and server together."));
    }
    Ok(response.server_version)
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
    pub(super) async fn submit_c(
        &self,
        mut request: CRunRequest,
    ) -> std::result::Result<tonic::Response<ToolReply>, Status> {
        let mut bytes=[0u8;16];
        getrandom::fill(&mut bytes).map_err(|_|Status::internal("cannot create a C request identity"))?;
        let id:String=bytes.iter().map(|b|format!("{b:02x}")).collect();
        request.request_id=id.clone();
        match self.submit_once(request).await {
            Err(e) if matches!(e.code(),Code::Cancelled|Code::Unavailable|Code::Unknown|Code::DeadlineExceeded|Code::Internal)=>{
                // A missing RPC response says nothing about target effects.
                // Only observe the original task, even for a server-side file.
                // The channel may see the cut before the peer is accepting
                // connections again. Retry only read-only recovery, never
                // submit_once. Keep the whole recovery within one deadline.
                let recovery=async {
                    for delay in [0,40,120,350,750] {
                        if delay!=0 {tokio::time::sleep(Duration::from_millis(delay)).await}
                        match self.find_task(&id).await {
                            Ok(reply)=>return Some(reply),
                            Err(status) if matches!(status.code(),Code::Unavailable|Code::Unknown|
                                Code::Internal|Code::Cancelled|Code::DeadlineExceeded)=>continue,
                            _=>break,
                        }
                    }
                    None
                };
                if let Ok(Some(reply))=tokio::time::timeout(Duration::from_secs(3),recovery).await{return Ok(reply)}
                Err(Status::new(e.code(),format!("C result unknown for request_id={id}. Check status and use script_wait with the original script_id. Do not repeat side effects. {}",e.message())))
            }
            other=>other,
        }
    }

    async fn find_task(&self,id:&str)->std::result::Result<tonic::Response<ToolReply>, Status> {
        self.verify(true).await?;
        let status=self.client.clone().status(self.request(HeartbeatRequest::default())).await?.into_inner();
        let tasks:Value=serde_json::from_slice(&status.c_tasks_json).map_err(|_|Status::internal("missing C task list"))?;
        let script_id=["active","recent"].into_iter().filter_map(|k|tasks[k].as_array()).flatten()
            .find(|t|t["request_id"]==id).and_then(|t|t["script_id"].as_u64())
            .ok_or_else(||Status::not_found("C submission missing or expired"))?;
        self.client.clone().script_wait(self.request(WaitScriptRequest{script_id,result_wait_ms:0,after:None})).await
    }

    async fn submit_once(
        &self,
        mut request: CRunRequest,
    ) -> std::result::Result<tonic::Response<ToolReply>, Status> {
        use script_frame::Body;
        request.audit_check = self.feed.is_some();
        let mut frames = self.client.clone().c_run(self.request(request)).await
            .map_err(|err| if err.code() == Code::Unimplemented {
                Status::unimplemented("This server does not support the C scripting protocol. Use matching aidbg and aidbg-server builds.")
            } else { err })?
            .into_inner();
        let call = tools::REQUEST.try_with(|r| r.call).ok().flatten().or_else(web::call_id);
        let mut record_check = self.feed.clone().map(|feed| move |record: ScriptAudit| {
            feed.log.data("source", json!({"session_id":feed.session,"call":call,
                "script":record.id,"src":record.src}));
            let result = serde_json::from_slice::<Value>(&record.result_json).ok();
            feed.log.data("check", json!({"session_id":feed.session,"call":call,
                "script":record.id,"result":result}));
        });
        while let Some(frame) = frames.message().await? {
            match frame.body {
                Some(Body::Reply(reply)) => {
                    // A zero-wait submission can return before the compiler.
                    // Keep reading its optional audit frame without delaying the caller.
                    if let Some(record) = record_check.take() {
                        tokio::spawn(async move {
                            if let Ok(Some(ScriptFrame{body:Some(Body::Audit(row))})) = frames.message().await {
                                record(row);
                            }
                        });
                    }
                    return Ok(tonic::Response::new(*reply))
                }
                Some(Body::Audit(row)) => {
                    if let Some(record) = record_check.take() {record(row)}
                }
                None => return Err(Status::internal("empty script frame")),
            }
        }
        Err(Status::unavailable("script stream ended without a reply"))
    }
}
