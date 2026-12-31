//! Signing in, connecting, disconnecting, automatic retries and the list of
//! devices. A flow runs on its own thread and takes turns with the window:
//! each `ui.call` is one uninterrupted step.
use crate::{
    adapter::Broker,
    api::{Cancel},
    sys::lock,
    app::*,
    engine::Command,
    exit::{address, Directory},
    gfx::Tone,
    lang::{self, l},
    session::{Session, SignIn},
    ui::*,
    win::{self, Ui},
};
use std::{
    sync::{atomic::Ordering::Relaxed, Arc},
    time::Duration,
};

/// The adapter helper of this session. The number tells two apart.
#[derive(Clone)]
pub struct Adapter {
    pub id: u64,
    pub broker: Arc<Broker>,
}
/// What must not have changed when a step continues a flow.
#[derive(Clone)]
pub struct Tag {
    pub sid: u64,
    pub epoch: u64,
    pub ip: String,
}
/// The last part of an address in 10.203.0.0/16.
pub fn peer(ip: &str) -> Option<u16> {
    let v: std::net::Ipv4Addr = ip.parse().ok()?;
    let o = v.octets();
    address(ip).then(|| u16::from_be_bytes([o[2], o[3]]))
}
pub fn flow(ui: &Ui, f: impl FnOnce(&Ui) -> Option<()> + Send + 'static) {
    let ui = ui.clone();
    std::thread::spawn(move || f(&ui));
}

impl App {
    pub fn tag(&self) -> Tag {
        Tag { sid: self.sid, epoch: epoch(self), ip: self.my_ip.clone() }
    }
    pub fn still(&self, t: &Tag) -> bool {
        self.sid == t.sid && self.session.is_some() && epoch(self) == t.epoch && self.my_ip == t.ip && !self.paused && !self.closing
    }
    fn new_session(&mut self) -> Arc<Session> {
        self.sid += 1;
        let (ui, sid, epoch) = (self.ui.clone(), self.sid, self.epoch.clone());
        let fresh = Session::new(self.store.clone(), move |note| {
            let at = epoch.load(Relaxed);
            ui.post(move |a| {
                let lost = note == crate::session::Note::Lost;
                if a.sid == sid && a.session.is_some() && (lost || crate::app::epoch(a) == at) {
                    a.note(note);
                }
            });
        });
        self.session = Some(fresh.clone());
        fresh
    }

    // ---- sign-in pages ----

    pub fn login(&mut self, note: &str) {
        self.sign_in_page(note, false);
        let name = self.account.clone();
        self.put("user", name);
    }
    fn sign_in_page(&mut self, note: &str, register: bool) {
        self.put("password", "");
        self.put("code", "");
        self.stop_editing();
        self.agreed = false;
        self.show("login", move |a| login_form(register, a.agreed));
        self.say(note);
    }
    fn submit(&mut self, register: bool) {
        if self.working || self.session.is_some() {
            return;
        }
        let user = self.typed_text("user").trim().to_owned();
        if user.encode_utf16().count() < 2 {
            return self.say(l("请输入 2–24 个字符的用户名。", "Enter a username of 2–24 characters."));
        }
        let password = self.typed_text("password").to_owned();
        if password.encode_utf16().count() < 6 {
            return self.say(l("密码至少 6 位。", "Enter at least 6 characters for your password."));
        }
        if register && !self.agreed {
            return self.say(l("请先阅读并同意用户协议和隐私政策。", "Read and accept the terms and privacy policy first."));
        }
        let invite = register.then(|| self.typed_text("code").trim().to_owned());
        self.put("password", "");
        self.put("code", "");
        self.stop_editing();
        self.account = user.clone();
        self.say(l("正在登录并连接…", "Signing in and connecting…"));
        self.frozen = true;
        self.working = true;
        let session = self.new_session();
        let sid = self.sid;
        flow(&self.ui, move |ui| {
            let how = SignIn::Password { username: &user, password: &password, invite: invite.as_deref() };
            let ok = session.open(how).is_ok() && connected(ui, &session, sid)?;
            ui.call(move |a| {
                if ok || a.closing || a.sid != sid {
                    return;
                }
                a.connection_lost(if invite.is_none() {
                    l("未能连接。请核对账号、网络、设备审批和解压目录。", "Could not connect. Check your account, network, device approval and extracted files.")
                } else {
                    l("注册或连接未完成。请检查用户名、注册码和网络，已注册的账号请直接登录。", "Registration or connection did not finish. Check the username, registration code and network. If already registered, sign in.")
                });
            })
        });
    }
    pub fn browser_sign_in(&mut self) {
        if self.working || self.session.is_some() {
            return;
        }
        self.account = self.typed_text("user").trim().to_owned();
        self.put("password", "");
        self.working = true;
        let cancel = Arc::new(Cancel::default());
        self.login_cancel = Some(cancel.clone());
        self.browser_page(None);
        let session = self.new_session();
        let sid = self.sid;
        flow(&self.ui, move |ui| {
            let show = |code: &str| {
                let code = code.to_owned();
                ui.call(move |a| {
                    if a.sid == sid && a.login_cancel.as_ref().is_some_and(|c| !c.is_set()) {
                        a.browser_page(Some(code));
                    }
                });
            };
            let mut ok = session.open(SignIn::Browser { show: &show, cancel: &cancel }).is_ok() && !cancel.is_set();
            if ok {
                let name = session.username();
                ui.call(move |a| {
                    a.login_cancel = None;
                    a.account = name;
                })?;
                ok = connected(ui, &session, sid)?;
            }
            ui.call(move |a| {
                if ok || a.closing || a.sid != sid {
                    return;
                }
                a.login_cancel = None;
                a.leave(
                    if cancel.is_set() {
                        ""
                    } else {
                        l(
                            "浏览器登录未完成。请检查网络、登录码有效期和设备审批，然后重试。",
                            "Browser sign-in did not finish. Check your connection, code expiry and device approval, then retry.",
                        )
                    },
                    false,
                );
            })
        });
    }
    fn browser_page(&mut self, code: Option<String>) {
        if self.closing {
            return;
        }
        let ready = code.is_some();
        self.hooks.code(code.as_deref());
        self.show("browser-login", move |_| browser_form(code.as_deref()));
        if ready {
            self.open_device_page();
        }
    }
    fn copy_code(&mut self, code: &str) {
        let ok = win::copy(code);
        self.say(if ok { l("登录码已复制。", "Code copied.") } else { l("请手动输入登录码。", "Enter the code manually.") });
    }
    fn open_device_page(&mut self) {
        if !self.browse(&device_page()) {
            self.say(l("请复制网址到浏览器打开。", "Copy the URL into a browser."));
        }
    }

    // ---- connection ----

    /// Ends the session. `keep` leaves the saved sign-in for the next start.
    pub fn leave(&mut self, note: &str, keep: bool) {
        self.reset_retry();
        if !keep {
            self.clear_always_exit();
        }
        self.always_exit = false;
        self.load_saved_exit = false;
        self.reset_adapter_choice();
        self.suspend_exit(false);
        self.working = true;
        self.auto_attempt = false;
        self.stop_polling();
        self.stop_test();
        self.paused = false;
        self.popup_off();
        let previous = self.session.take();
        self.sid += 1;
        self.end_pair();
        self.prefs = Default::default();
        self.my_ip.clear();
        self.goal = Goal::Nothing;
        self.exit = Exit::None;
        self.offers.clear();
        self.directory = Directory::default();
        self.devices.clear();
        self.filter = 0;
        self.put("search", "");
        self.stale = true;
        self.dirty = true;
        let (net, note) = (self.net.clone(), note.to_owned());
        flow(&self.ui, move |ui| {
            {
                let _one = lock(&net);
                release(ui, false)?;
            }
            if let Some(s) = previous {
                if keep { s.close() } else { s.disconnect() }
            }
            ui.call(move |a| {
                a.working = false;
                if a.closing {
                    a.outside.push(Box::new(win::close));
                } else {
                    a.login(&note);
                }
            })
        });
    }
    /// The tray, the installer and the last window all end here.
    pub fn quit(&mut self) {
        if self.closing {
            return;
        }
        if let Some(c) = &self.login_cancel {
            c.cancel();
        }
        self.closing = true;
        self.frozen = true;
        self.popup_off();
        self.win.hide_tray();
        self.leave("", true);
    }
    pub fn sign_out(&mut self) {
        if self.working || self.session.is_none() {
            return;
        }
        let sid = self.sid;
        self.approve(l("断开网络并清除本机的登录状态？", "Disconnect and clear your saved sign-in?"), move |a| {
            if !a.working && !a.closing && a.sid == sid {
                a.leave("", false);
            }
        });
    }
    pub fn toggle_connection(&mut self) {
        if self.working || self.changing || self.closing || self.session.is_none() {
            return;
        }
        let (paused, sid) = (self.paused, self.sid);
        if paused || !self.full && self.exit == Exit::None && self.tun.is_none() {
            return self.change_connection(false);
        }
        let ask = if self.chosen.is_none() {
            l("断开组网也会停止出口和虚拟网卡。继续吗？", "Disconnecting also stops exit sharing and the virtual adapter. Continue?")
        } else {
            l(
                "断开后将使用本机网络。下次在本次登录中连接时，会尝试恢复同一出口。若不想恢复，请先选择「无」。继续吗？",
                "Disconnecting restores local routing. Reconnecting in this session will retry the same exit. Select None first to forget it. Continue?",
            )
        };
        self.approve(ask, move |a| {
            if a.sid == sid && !a.paused {
                a.change_connection(false);
            }
        });
    }
    pub fn change_connection(&mut self, automatic: bool) {
        let Some(s) = self.session.clone() else { return };
        if self.working || self.changing || self.closing || self.auto_attempt || automatic && !self.may_retry() {
            return;
        }
        self.reset_retry();
        self.auto_attempt = automatic;
        self.working = true;
        self.stop_polling();
        self.frozen |= !automatic;
        let (sid, resume, net) = (self.sid, self.paused, self.net.clone());
        self.say(if resume { l("正在重新连接…", "Reconnecting…") } else { l("正在断开…", "Disconnecting…") });
        self.update_tray();
        if resume {
            return flow(&self.ui, move |ui| {
                let mut ok = s.open(SignIn::Resume).is_ok();
                if ok && automatic {
                    let (same, wants) = (s.clone(), s.wants_connection());
                    let keep = ui.call(move |a| a.sid != sid || a.reconnect.on && wants)?;
                    if !keep {
                        let _ = same.pause();
                        ok = false;
                    }
                }
                ok = ok && connected(ui, &s, sid)?;
                ui.call(move |a| {
                    if !ok && !a.closing && a.sid == sid {
                        a.connection_lost(l("连接中断。", "Connection interrupted."));
                    }
                })
            });
        }
        self.suspend_exit(true);
        flow(&self.ui, move |ui| {
            {
                let _one = lock(&net);
                release(ui, true)?;
            }
            // A second try matters: the saved state must say "paused".
            let ok = s.pause().is_ok() || !s.wants_connection() || s.pause().is_ok();
            ui.call(move |a| {
                if a.sid != sid || a.closing {
                    return;
                }
                if !ok {
                    return a.leave(l("连接已关闭。", "Connection closed."), true);
                }
                a.paused = true;
                a.stop_test();
                a.offers.clear();
                a.directory = Directory::default();
                a.devices.iter_mut().for_each(|d| d.online = false);
                a.working = false;
                a.auto_attempt = false;
                a.home();
                a.update_polling();
            })
        });
    }
    pub fn connection_lost(&mut self, reason: &str) {
        if self.closing {
            return;
        }
        self.reset_retry();
        let mut reason = reason.to_owned();
        if self.full {
            reason += l(" 远端出口已断开，设备可能恢复本机网络。", " Remote exit disconnected. Local routing may resume.");
        }
        let Some(s) = self.session.clone().filter(|s| s.has_login()) else {
            return self.leave(&format!("{reason} {}", l("请重新登录。", "Sign in again.")), false);
        };
        let dropped = !self.paused;
        self.working = true;
        self.auto_attempt = false;
        self.stop_polling();
        self.stop_test();
        self.paused = true;
        let wants = s.wants_connection();
        self.suspend_exit(wants);
        self.offers.clear();
        self.directory = Directory::default();
        self.devices.clear();
        self.my_ip.clear();
        self.dirty = true;
        let (sid, net) = (self.sid, self.net.clone());
        flow(&self.ui, move |ui| {
            {
                let _one = lock(&net);
                release(ui, wants)?;
            }
            ui.call(move |a| {
                if a.closing || a.sid != sid {
                    return;
                }
                a.working = false;
                let queued = a.schedule_retry();
                // A failed retry changes nothing on an open page.
                if a.settings_open() && !(dropped && a.page() == "account-share") {
                    a.frozen = false;
                    a.dirty = true;
                    a.update_tray();
                } else {
                    a.home();
                }
                if queued {
                    reason += &format!(" {}{}", a.reconnect.seconds, l(" 秒后自动重试。", "s until retry."));
                }
                a.say(reason);
            })
        });
    }
    /// Continues the saved sign-in after the program started.
    pub fn restore(&mut self) {
        if self.closing || self.session.is_some() || self.working {
            return;
        }
        self.working = true;
        let s = self.new_session();
        let sid = self.sid;
        self.frozen = true;
        self.say(l("正在恢复登录…", "Restoring sign-in…"));
        self.update_tray();
        flow(&self.ui, move |ui| {
            if !s.restore() {
                s.close();
                return ui.call(move |a| {
                    if a.sid == sid && !a.closing {
                        a.session = None;
                        a.sid += 1;
                        a.working = false;
                        a.login("");
                    }
                });
            }
            let (name, wants) = (s.username(), s.wants_connection());
            let go = ui.call(move |a| {
                a.account = name;
                // The saved manual pause is separate from this local switch.
                a.paused = !(a.reconnect.on && wants);
                a.load_saved_exit = true;
                if a.paused && a.sid == sid && !a.closing {
                    a.working = false;
                    a.home();
                    a.update_tray();
                    return false;
                }
                a.say(l("正在恢复连接…", "Reconnecting…"));
                true
            })?;
            if !go {
                return Some(());
            }
            let ok = s.open(SignIn::Resume).is_ok() && connected(ui, &s, sid)?;
            ui.call(move |a| {
                if !ok && !a.closing && a.sid == sid {
                    a.connection_lost(l("暂时无法连接。", "Unable to connect."));
                }
            })
        });
    }

    // ---- automatic retry ----

    pub fn retrying(&self) -> bool {
        self.win.waiting("retry")
    }
    pub fn reset_retry(&mut self) {
        self.win.cancel("retry");
    }
    fn may_retry(&self) -> bool {
        let ready = |s: &Arc<Session>| s.has_login() && s.wants_connection();
        self.reconnect.on && self.paused && !self.closing && self.session.as_ref().is_some_and(ready)
    }
    pub fn schedule_retry(&mut self) -> bool {
        self.reset_retry();
        if self.auto_attempt || !self.may_retry() {
            return false;
        }
        let sid = self.sid;
        self.win.after("retry", Duration::from_secs(self.reconnect.seconds.into()), move |a| {
            if a.sid != sid || !a.may_retry() {
                a.update_tray();
            } else if a.working || a.changing || a.prefs.saving {
                a.schedule_retry();
            } else {
                a.change_connection(true);
            }
        });
        true
    }
    pub fn stop_retry(&mut self) {
        let Some(s) = self.session.clone() else { return };
        if self.busy() || !self.paused || self.closing {
            return;
        }
        let (sid, own) = (self.sid, !self.auto_attempt);
        // Marks the pause at once, even while an attempt waits for an answer.
        // That attempt redraws the page itself.
        if own {
            self.reset_retry();
            self.working = true;
        }
        flow(&self.ui, move |ui| {
            let ok = s.pause().is_ok();
            ui.call(move |a| {
                if !own || a.sid != sid || a.closing {
                    return;
                }
                a.working = false;
                if ok {
                    a.home();
                } else {
                    a.leave(l("请重新登录。", "Please sign in again."), false);
                }
            })
        });
    }

    // ---- polling ----

    pub fn update_polling(&mut self) {
        if self.poll_every == 0 {
            return;
        }
        let mut every = match (self.win.visible(), self.page()) {
            (false, _) => 18,
            (_, "ping") => 4,
            _ => 8,
        };
        if self.awaiting {
            every = every.min(self.reconnect.seconds.max(5).into());
        }
        if self.poll_every != every {
            self.poll_every = every;
            self.poll();
        }
    }
    fn poll(&mut self) {
        self.win.after("poll", Duration::from_secs(self.poll_every), |a| {
            a.poll();
            a.refresh_devices();
            if a.store.auto_update() {
                a.check_release(false);
            }
        });
    }
    pub fn start_polling(&mut self) {
        self.poll_every = 18;
        self.poll();
        self.update_polling();
    }
    fn stop_polling(&mut self) {
        self.poll_every = 0;
        self.win.cancel("poll");
    }

    // ---- devices ----

    pub fn refresh_devices(&mut self) {
        if !self.loading && !self.working {
            self.load_devices();
        }
    }
    /// Runs `then` once the list is up to date or could not be read.
    pub fn load_devices_then(&mut self, then: impl Fn(&mut App) + 'static) {
        self.after_loading.push(act(then));
        self.load_devices();
    }
    fn loaded(&mut self) {
        for f in std::mem::take(&mut self.after_loading) {
            f(self);
        }
    }
    /// Own devices for the tunnel. It takes at most 63, so the exit in use
    /// and the device being tested go first.
    fn peers(&self) -> Vec<String> {
        let exit = self.chosen.as_ref().map(|c| &c.ip);
        let mut peers: Vec<_> = self.devices.iter().filter(|d| !d.blocked && d.ip != self.my_ip && address(&d.ip)).collect();
        peers.sort_by_key(|d| (!(Some(&d.ip) == exit || d.ip == self.ping.ip), !d.online));
        let mut out: Vec<String> = Vec::new();
        for d in peers {
            if out.len() < 63 && !out.contains(&d.ip) {
                out.push(d.ip.clone());
            }
        }
        out
    }
    pub fn send_peers(&mut self) -> bool {
        let peers = self.peers();
        self.send(Command::Peers(peers))
    }
    pub fn load_devices(&mut self) {
        let Some(s) = self.session.clone().filter(|_| !self.paused && !self.working && !self.closing) else {
            return self.loaded();
        };
        if std::mem::replace(&mut self.loading, true) {
            return;
        }
        let tag = self.tag();
        let failed = l("更新列表失败，已暂停 Ping。", "Refresh failed. Ping paused.");
        flow(&self.ui, move |ui| {
            let done = |ui: &Ui, tag: Tag| {
                ui.call(move |a| {
                    a.loading = false;
                    a.dirty = true;
                    a.loaded();
                    a.check_ping();
                    if !a.stale {
                        a.sync_station();
                        a.sync_remote();
                        a.sync_network();
                    }
                    if a.sid == tag.sid && crate::app::epoch(a) != tag.epoch && !a.paused && !a.working && !a.closing {
                        a.refresh_devices();
                    }
                })
            };
            let Ok(rows) = s.devices() else {
                let t = tag.clone();
                ui.call(move |a| {
                    if a.still(&t) && !a.working {
                        a.apply_directory(Directory::default());
                        a.stale = true;
                        a.say(failed);
                    }
                })?;
                return done(ui, tag);
            };
            let (list, shared, t) = (rows.clone(), s.shared_devices(), tag.clone());
            let go = ui.call(move |a| {
                if !a.still(&t) || a.working {
                    return false;
                }
                a.devices = list.into_iter().filter(|d| !d.ip.is_empty()).collect();
                let own = a.my_ip.clone();
                let key = |d: &crate::exit::Device| (d.ip != own, !d.favorite, !d.online, d.name.to_lowercase());
                a.devices.sort_by_cached_key(key);
                a.shared = shared;
                a.dirty = true;
                let same = std::mem::take(&mut a.directory);
                let ok = !a.keeping_exit() || a.chosen.as_ref().is_some_and(|c| c.shared) || a.check_exit(&same);
                a.directory = same;
                if !ok || !a.send_peers() {
                    return false;
                }
                a.stale = false;
                if a.bubble_text() == failed {
                    a.say("");
                }
                true
            })?;
            if go {
                let next = s.exit_peers(&rows);
                let t = tag.clone();
                ui.call(move |a| {
                    if !a.still(&t) || a.working {
                        return;
                    }
                    let known = next.is_ok();
                    let next = next.unwrap_or_default();
                    if a.check_exit(&next) && a.apply_directory(next) {
                        a.find_previous_exit(known);
                    }
                })?;
            }
            done(ui, tag)
        });
    }
    fn apply_directory(&mut self, next: Directory) -> bool {
        if (next.count() != 0 || self.directory.count() != 0) && !self.send(Command::Grants(next.rows())) {
            return false;
        }
        self.directory = next;
        self.offers = std::mem::take(&mut self.offers).into_iter().filter(|p| self.may_use_exit(*p)).collect();
        self.dirty = true;
        true
    }
    /// Direct paths age, which changes labels without an event.
    pub fn refresh_routes(&mut self) {
        self.win.cancel("routes");
        let Some(s) = self.session.as_ref().filter(|_| !self.closing && !self.paused && self.win.visible()) else {
            return;
        };
        let next = s.next_path_expiry();
        self.dirty = true;
        if let Some(t) = next {
            self.win.after("routes", t, App::refresh_routes);
        }
    }
    pub fn pin(&mut self, ip: &str) {
        let (Some(s), Some(d)) = (self.session.clone(), self.lookup(ip).cloned()) else {
            return;
        };
        if self.working || self.paused {
            return;
        }
        let sid = self.sid;
        flow(&self.ui, move |ui| {
            let ok = s.favorite(&d.id, !d.favorite).is_ok();
            ui.call(move |a| {
                if a.sid != sid {
                } else if ok {
                    a.home();
                    a.refresh_devices();
                } else {
                    a.say(l("未能保存置顶状态。", "Could not update pinned devices."));
                }
            })
        });
    }
}

/// The steps that follow every successful connection. False when it is not
/// usable after all.
fn connected(ui: &Ui, s: &Arc<Session>, sid: u64) -> Option<bool> {
    let ip = s.ip();
    let first = ui.call(move |a| {
        if a.closing || a.sid != sid {
            return None;
        }
        if ip.is_empty() {
            return Some(false);
        }
        let fresh = matches!(a.page(), "login" | "browser-login") && !a.load_saved_exit && !a.paused;
        a.my_ip = ip;
        a.paused = false;
        a.remote.fresh();
        a.network.fresh();
        if fresh {
            // A new sign-in does not inherit the choice of an earlier one.
            a.store.save_exit(None);
        } else {
            a.restore_exit_choice();
        }
        Some(true)
    })?;
    let Some(true) = first else {
        return Some(first.is_none());
    };
    let ready = crate::route::restore_adapter(ui, s, sid)?;
    let (ip, persistent) = (s.ip(), s.persistent());
    ui.call(move |a| {
        if a.closing || a.sid != sid {
            return true;
        }
        if a.my_ip != ip {
            return false;
        }
        let automatic = std::mem::take(&mut a.auto_attempt);
        let first = matches!(a.page(), "login" | "browser-login");
        a.working = false;
        a.reset_retry();
        a.start_polling();
        if automatic && a.settings_open() {
            if a.page() == "account" && a.prefs.loaded.is_none() {
                a.open_account();
            }
            a.say(l("已重新连接。", "Reconnected."));
        } else {
            a.home();
            a.say("");
        }
        a.frozen = false;
        a.update_tray();
        if !ready {
            a.say(crate::route::recovery_hint());
        }
        a.load_devices_then(move |a| {
            if first && !persistent && a.sid == sid {
                a.say(l("系统安全存储不可用，本次登录仅在程序运行时有效。", "Secure storage unavailable. Sign-in lasts until you quit."));
            }
        });
        true
    })
}

/// Takes the adapter away. With `keep` its approval stays for this run, but
/// never a live interface, DNS or routes. The caller holds `App::net`.
pub fn release(ui: &Ui, keep: bool) -> Option<()> {
    let (active, parked) = ui.call(move |a| {
        a.full = false;
        a.dirty = true;
        let active = a.tun.take();
        if let (Some(_), Some(s)) = (&active, &a.session) {
            let _ = s.send(Command::Adapter(None));
        }
        (active, if keep { None } else { a.parked.take() })
    })?;
    if let Some(p) = parked {
        p.broker.close();
    }
    let Some(t) = active else { return Some(()) };
    if keep && t.broker.pause().is_ok() {
        let left = ui.call(move |a| {
            if a.closing || a.session.is_none() || a.restore_for.is_none() || !t.broker.available() {
                return Some(t);
            }
            a.parked = Some(t);
            None
        })?;
        if let Some(t) = left {
            t.broker.close();
        }
    } else {
        t.broker.close();
    }
    Some(())
}
pub fn device_page() -> String {
    format!("{}/user/#/device", crate::store::SITE)
}
fn login_bar() -> Node {
    let language = plain(if lang::english() { "简体中文" } else { "English" }, |a| {
        if !a.working && a.session.is_none() {
            a.choose_language(if lang::english() { lang::Choice::Chinese } else { lang::Choice::English });
        }
    });
    let mut language = language.pad(10., 5.);
    if let Kind::Text { font, .. } = &mut language.kind {
        font.size = 14.;
    }
    row(vec![
        mark().right(9.),
        text("hahascale", 18., Tone::Ink).bold().single().grow(),
        language,
        icon_button("web", l("打开官网", "Open website"), Tone::Accent, |a| a.open_web("site")),
    ])
    .margin(18., 8., -2., 8.)
}
fn login_layout(bar: Option<Node>, body: Vec<Node>) -> Node {
    let mut all: Vec<Node> = bar.into_iter().collect();
    all.push(col(body).max_w(414.).margin(24., 0., 16., 0.).v(Side::Center).grow());
    scroll("login", col(all).v(Side::Stretch)).right(8.)
}
/// Nobody registers without having seen the terms. Not ticked in advance.
fn agreement(agreed: bool) -> Node {
    let (back, line) = if agreed { (Tone::Accent, Tone::Accent) } else { (Tone::Surface, Tone::Muted) };
    let mark = if agreed { vec![icon("check", Tone::White, 16.)] } else { vec![] };
    let words = l("我已阅读并同意用户协议和隐私政策", "I have read and accept the terms and privacy policy");
    let tick = layers(mark).size(22., 22.).radius(6.).back(back).line(line).right(10.);
    press(row(vec![tick, text(words, 14., Tone::Ink).grow()]).min_h(48.), words, |a| {
        a.agreed = !a.agreed;
        a.dirty = true;
    })
}
fn login_form(register: bool, agreed: bool) -> Node {
    let mut form = vec![
        text(if register { l("创建账号", "Create an account") } else { l("登录我的网络", "Sign in to your network") }, 27., Tone::Ink)
            .bold()
            .margin(0., 15., 0., 8.),
        text(
            l("登录后，用内网 IP 访问同一账号下的设备。", "Sign in to reach devices on this account using their private IPs."),
            15.,
            Tone::Muted,
        )
        .bottom(6.),
    ];
    let name = l("用户名", "Username");
    labelled(&mut form, name, field("user", name, l("输入账号名称", "Enter your username"), 24, false));
    let name = l("密码", "Password");
    labelled(&mut form, name, field("password", name, "", 8192, true));
    if register {
        let name = l("注册码", "Registration code");
        labelled(&mut form, name, field("code", name, l("开放注册时可留空", "Optional for open registration"), 256, true));
        form.push(agreement(agreed).top(12.));
        form.push(plain(l("查看用户协议和隐私政策", "Read the terms and privacy policy"), |a| a.open_web("terms")));
    }
    let title = if register { l("注册并连接", "Register and connect") } else { l("登录并连接", "Sign in and connect") };
    form.push(primary(title, move |a| a.submit(register)).enter().top(24.));
    if !register {
        form.push(button(l("通过浏览器登录", "Sign in with browser"), App::browser_sign_in).top(10.));
    }
    let title = if register { l("已有账号，返回登录", "Already registered? Sign in") } else { l("注册新账号", "Create an account") };
    let other = plain(title, move |a| {
        if !a.working && a.session.is_none() {
            a.sign_in_page("", !register);
        }
    });
    form.push(other.min_h(48.).margin(0., 5., 0., 28.));
    login_layout(Some(login_bar()), form)
}
fn browser_form(code: Option<&str>) -> Node {
    let mut form = vec![text(l("通过浏览器登录", "Sign in with browser"), 24., Tone::Ink).bold().centered()];
    let words = |t: &str| text(t, 15., Tone::Muted).centered();
    match code {
        None => form.push(words(l("正在获取登录码…", "Requesting a sign-in code…")).top(18.)),
        Some(code) => {
            let (one, two) = (code.to_owned(), code.to_owned());
            form.push(
                text(code, 30., Tone::Violet)
                    .bold()
                    .centered()
                    .name(l("复制登录码", "Copy code"))
                    .tip()
                    .on(move |a| a.copy_code(&one))
                    .margin(0., 18., 0., 16.),
            );
            form.push(words(l(
                "请在下面的网址输入登录码并确认登录，然后返回应用。登录码 5 分钟内有效，请勿发给他人。",
                "Enter this code on the page below, approve sign-in, then return to the app. The code expires in 5 minutes. Keep it private.",
            )));
            form.push(
                text(device_page(), 15., Tone::Ink)
                    .bold()
                    .centered()
                    .name(l("复制网址", "Copy URL"))
                    .tip()
                    .on(|a| a.copy(&device_page()))
                    .margin(0., 12., 0., 18.),
            );
            form.push(primary(l("复制登录码并打开浏览器", "Copy code and open browser"), move |a| {
                if a.login_cancel.as_ref().is_some_and(|c| !c.is_set()) {
                    a.copy_code(&two);
                    a.open_device_page();
                }
            }));
        }
    }
    form.push(
        button(l("取消", "Cancel"), |a| {
            if let Some(c) = &a.login_cancel {
                c.cancel();
            }
            a.frozen = true;
            a.say(l("正在取消…", "Canceling…"));
        })
        .top(12.),
    );
    login_layout(None, form)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn addresses_and_peers_match() {
        assert_eq!(peer("10.203.1.5"), Some(261));
        assert_eq!(peer(&crate::engine::ip(261)), Some(261));
        assert_eq!(peer("192.168.1.5"), None);
    }
}
