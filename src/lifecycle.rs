use super::*;
use anyhow::ensure;

const GRACE: u64 = 15 * 60;

impl Circle {
    pub(super) fn active(&self, now: u64) -> bool {
        self.delete_at.is_none_or(|deadline| deadline > now)
    }
    pub(super) fn check_code(&mut self, code: &str, now: u64) -> Result<u64> {
        ensure!(self.active(now), "圈子已注销");
        if now >= self.attempts.0 + 60 {
            self.attempts = (now, 0);
        }
        ensure!(self.attempts.1 < 6, "尝试过多，请稍后重试");
        self.attempts.1 += 1;
        ensure!(
            code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()),
            "需要六位验证码"
        );
        let secret =
            totp::base32_decode(&self.totp_secret).ok_or_else(|| anyhow!("invalid secret"))?;
        let step = totp::verify_totp(&secret, code, now)
            .ok_or_else(|| anyhow!("Aegis 验证码错误或已过期"))?;
        self.attempts = (now, 0);
        Ok(step)
    }
}

impl ServerState {
    pub(super) fn expire(&self, now: u64) -> Result<()> {
        let mut store = self.store.lock().unwrap();
        if store.circles.values().all(|c| c.active(now)) {
            return Ok(());
        }
        // Removing a peer drops its disconnect sender, including during a blocked write.
        self.peers.lock().unwrap().retain(|_, p| {
            store
                .circles
                .get(&p.username)
                .is_some_and(|c| c.active(now))
        });
        let mut next = store.clone();
        next.circles.retain(|_, c| c.active(now));
        save_store(&self.dir, &next)?;
        *store = next;
        Ok(())
    }

    pub(super) fn control(
        &self,
        user: &str,
        action: u8,
        proof: &str,
        confirmation: &str,
        device: &[u8; 16],
        nonce: &[u8; 32],
        now: u64,
    ) -> Result<Frame> {
        let user = validate_username(user).map_err(anyhow::Error::msg)?;
        ensure!(action <= 2, "未知操作");
        let mut store = self.store.lock().unwrap();
        let c = store
            .circles
            .get_mut(&user)
            .filter(|c| c.active(now))
            .ok_or_else(|| anyhow!("圈子不存在或已注销"))?;
        let step = if proof.len() == 64 {
            let mac: [u8; 32] = hex::decode(proof)?
                .try_into()
                .map_err(|_| anyhow!("invalid proof"))?;
            let token = c
                .devices
                .get(&hex::encode(device))
                .and_then(|d| hex::decode(&d.token).ok())
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| anyhow!("设备未授权"))?;
            ensure!(
                crypto::auth_verify_v2(
                    &token,
                    nonce,
                    device,
                    &format!("circle/{action}/{user}"),
                    &mac
                ),
                "设备验证失败"
            );
            None
        } else {
            Some(c.check_code(proof, now)?)
        };
        let old = (c.delete_at, c.last_schedule_step);
        if action == 1 {
            ensure!(confirmation == user, "请重新输入圈子名确认");
            if c.delete_at.is_none() {
                if let Some(step) = step {
                    ensure!(
                        c.last_schedule_step.is_none_or(|s| step > s),
                        "请等待新的 Aegis 验证码"
                    );
                    c.last_schedule_step = Some(step);
                }
                c.delete_at = Some(now + GRACE);
            }
        } else if action == 2 {
            c.delete_at = None;
        }
        let remaining = c.delete_at.unwrap_or(0).saturating_sub(now);
        if old.0 != c.delete_at
            && let Err(e) = save_store(&self.dir, &store)
        {
            let c = store.circles.get_mut(&user).unwrap();
            (c.delete_at, c.last_schedule_step) = old;
            warn!("save lifecycle: {e}");
            bail!("保存失败，操作未生效")
        }
        Ok(Frame::CircleStatus { remaining })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Result<ServerState> {
        let dir = std::env::temp_dir().join(format!(
            "sy-life-{}",
            hex::encode(sy_proto::random_bytes::<12>()?)
        ));
        std::fs::create_dir(&dir)?;
        let c = Circle {
            enc_key: hex::encode([7; 32]),
            totp_secret: totp::base32_encode(&[4; 20]),
            devices: HashMap::from([(
                hex::encode([1; 16]),
                DeviceRecord {
                    name: "test".into(),
                    token: hex::encode([2; 32]),
                    created_unix: 1,
                    device_type: String::new(),
                    os: String::new(),
                },
            )]),
            last_schedule_step: None,
            delete_at: None,
            attempts: (0, 0),
        };
        let store = CircleStore {
            circles: HashMap::from([("alice".into(), c.clone()), ("bob".into(), c)]),
        };
        save_store(&dir, &store)?;
        Ok(ServerState {
            dir,
            role: ServerRole::Core,
            cluster_secret: None,
            relays: Vec::new(),
            store: Mutex::new(store),
            peers: Mutex::default(),
            direct_routes: Mutex::default(),
            item_senders: Mutex::default(),
        })
    }
    fn mac(action: u8) -> String {
        hex::encode(crypto::auth_response_v2(
            &[2; 32],
            &[3; 32],
            &[1; 16],
            &format!("circle/{action}/alice"),
        ))
    }
    #[test]
    fn deadline_restart_and_eviction() -> Result<()> {
        let s = fixture()?;
        let run = |action, proof: &str, confirmation: &str, now| {
            s.control(
                "alice",
                action,
                proof,
                confirmation,
                &[1; 16],
                &[3; 32],
                now,
            )
        };
        assert!(run(1, &mac(0), "alice", 1000).is_err());
        assert!(run(1, &mac(1), "", 1000).is_err());
        assert_eq!(
            run(1, &mac(1), "alice", 1000)?,
            Frame::CircleStatus { remaining: 900 }
        );
        *s.store.lock().unwrap() = load_store(&s.dir)?;
        assert_eq!(
            run(1, &mac(1), "alice", 1899)?,
            Frame::CircleStatus { remaining: 1 }
        );
        let (ctrl_tx, _ctrl_rx) = mpsc::channel(1);
        let (tx, _rx) = mpsc::channel(1);
        let (decisions, _) = mpsc::channel(1);
        let (disconnect, mut closed) = tokio::sync::oneshot::channel();
        s.peers.lock().unwrap().insert(
            1,
            Peer {
                username: "alice".into(),
                device: [1; 16],
                capable: false,
                v2_ctrl: false,
                last_pong_ms: Arc::new(AtomicU64::new(0)),
                ctrl_tx,
                tx,
                decisions,
                _disconnect: disconnect,
            },
        );
        s.expire(1899)?;
        assert!(s.peers.lock().unwrap().contains_key(&1));
        assert!(run(2, &mac(2), "", 1900).is_err());
        s.expire(1900)?;
        assert!(matches!(
            closed.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        ));
        let db = load_store(&s.dir)?;
        assert!(!db.circles.contains_key("alice") && db.circles.contains_key("bob"));
        std::fs::remove_dir_all(s.dir)?;
        Ok(())
    }
    #[test]
    fn outside_cancel_no_join_and_no_replay() -> Result<()> {
        let s = fixture()?;
        let code = totp::totp_code(&[4; 20], 1000);
        let outside = |action, proof: &str| {
            s.control("alice", action, proof, "alice", &[9; 16], &[8; 32], 1000)
        };
        assert!(outside(1, "bad").is_err());
        assert_eq!(outside(1, &code)?, Frame::CircleStatus { remaining: 900 });
        assert_eq!(
            s.control("alice", 2, &mac(2), "", &[1; 16], &[3; 32], 1001)?,
            Frame::CircleStatus { remaining: 0 }
        );
        assert!(outside(1, &code).is_err());
        s.control("alice", 1, &mac(1), "alice", &[1; 16], &[3; 32], 1001)?;
        assert_eq!(outside(2, &code)?, Frame::CircleStatus { remaining: 0 });
        s.expire(2000)?;
        let db = load_store(&s.dir)?;
        assert_eq!(db.circles["alice"].devices.len(), 1);
        assert!(db.circles["alice"].delete_at.is_none());
        std::fs::remove_dir_all(s.dir)?;
        Ok(())
    }
}
