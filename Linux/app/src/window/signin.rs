//! Sign-in with a password or the browser, and permission to control the service.
use super::{app, link, link::Status, post, ui::*, work, App, Page, Tint};
use gtk::{prelude::*, Widget};
use hahascale::{
    api::{Fail, Login, SITE},
    core,
    text::{self, L},
};
use std::{net::Shutdown, rc::Rc};

fn bar(redraw: impl Fn(&App) + 'static) -> Widget {
    let language = small_button(L("English", "简体中文"), "soft", move || {
        let app = app();
        app.choose_language(if text::chinese() { "en" } else { "zh" });
        redraw(&app);
    });
    let web = icon_button("web", L("打开官网", "Open website"), Tint::Accent, || app().open_web("/"));
    let name = single("hahascale", 18, Tint::Ink, true);
    let brand = beside(mark(30).after(9).any(), name.any());
    let all = row(brand.any(), vec![language.middle().any(), web.any()]).gap(8, 8);
    all.set_margin_start(18);
    all.set_margin_end(6);
    all.any()
}

impl App {
    fn login_page(&self, page: Page, top: Option<Widget>, form: gtk::Box) {
        let body = stack(top.into_iter().collect());
        body.pack_start(&form.clone().middle(), true, true, 0);
        self.show_page(page, &scroll(&body), vec![]);
        self.clamp(&form, 414);
    }
    pub fn login(&self, note: &str) {
        self.login_form(note, false, "");
    }
    fn login_form(&self, note: &str, register: bool, name: &str) {
        let user = entry(name, 24, L("输入账号名称", "Enter your username"), false);
        let password = entry("", 8192, "", true);
        let code = entry("", 256, L("开放注册时可留空", "Optional for open registration"), true);
        let title = if register { L("创建账号", "Create an account") } else { L("登录我的网络", "Sign in to your network") };
        let form = stack(vec![
            label(title, 27, Tint::Ink, true).gap(15, 8).any(),
            label(
                L("登录后，用内网 IP 访问同一账号下的设备。", "Sign in to reach devices on this account using their private IPs."),
                15, Tint::Muted, false,
            ).gap(0, 6).any(),
        ]);
        let mut fields = vec![
            field(L("用户名", "Username"), &user),
            field(L("密码", "Password"), &password),
        ];
        if register {
            fields.push(field(L("注册码", "Registration code"), &code));
        }
        for f in fields {
            form.add(&f);
        }
        // Nobody registers without having seen the terms. Not ticked in advance.
        let (agree, agreed) = tick(L("我已阅读并同意用户协议和隐私政策", "I have read and accept the terms and privacy policy"));
        if register {
            form.add(&agree.gap(12, 0));
            let words = centered(L("查看用户协议和隐私政策", "Read the terms and privacy policy"), 15, Tint::Violet, true);
            form.add(&button(&words, "plain", || app().open_web("/terms.html")).least(-1, 40));
        }
        let (u, p, c) = (user.clone(), password.clone(), code.clone());
        let submit: Rc<dyn Fn()> = Rc::new(move || {
            let app = app();
            let (name, secret) = (u.text().trim().to_string(), p.text().to_string());
            if name.chars().count() < 2 {
                return app.message(L("请输入 2–24 个字符的用户名。", "Enter a username of 2–24 characters."));
            }
            if secret.chars().count() < 6 {
                return app.message(L("密码至少 6 位。", "Enter at least 6 characters for your password."));
            }
            if register && !agreed.get() {
                return app.message(L("请先阅读并同意用户协议和隐私政策。", "Read and accept the terms and privacy policy first."));
            }
            let invite = register.then(|| c.text().trim().to_string());
            p.set_text("");
            c.set_text("");
            let lost = if register {
                L("注册或连接未完成。请检查用户名、注册码和网络，已注册的账号请直接登录。",
                  "Registration or connection did not finish. Check the username, registration code and network. If already registered, sign in.")
            } else {
                L("未能连接。请核对账号、网络和设备审批。", "Could not connect. Check your account, network and device approval.")
            };
            app.connect(L("正在登录并连接…", "Signing in and connecting…"), lost, move || link::sign_in(&name, &secret, invite.as_deref()));
        });
        for e in [&user, &password, &code] {
            let submit = submit.clone();
            e.connect_activate(move |_| submit());
        }
        let go = if register { L("注册并连接", "Register and connect") } else { L("登录并连接", "Sign in and connect") };
        form.add(&main_button(go, move || submit()).gap(24, 0));
        if !register {
            form.add(&soft_button(L("通过浏览器登录", "Sign in with browser"), || app().sign_in_browser()).gap(10, 0));
        }
        // The window of 1.9.2 kept its own sign-in. It moves to the service only if the user wants that.
        if let Some(login) = core::read_login(&self.folder).filter(|_| !register) {
            let title = L("继续使用 ", "Continue as ").to_string() + &login.username;
            form.add(&soft_button(&title, move || app().continue_as(login.clone())).gap(10, 0));
        }
        let other = if register { L("已有账号，返回登录", "Already registered? Sign in") } else { L("注册新账号", "Create an account") };
        let u = user.clone();
        let words = centered(other, 15, Tint::Violet, true);
        form.add(&button(&words, "plain", move || app().login_form("", !register, &u.text())).least(-1, 48).gap(5, 28));
        self.login_page(Page::Login, Some(bar(move |app| app.login_form("", register, &user.text()))), form);
        self.message(note);
    }
    fn continue_as(&self, login: Login) {
        self.connect(L("正在恢复登录…", "Restoring sign-in…"), "", move || {
            link::authorise()?;
            let status = link::adopt(&login)?;
            core::clear_login(&text::data_folder());
            Ok(status)
        });
    }
    /// Run a sign-in and show the devices afterwards.
    fn connect(&self, progress: &str, lost: &'static str, job: impl FnOnce() -> Result<Status, Fail> + Send + 'static) {
        if self.get(|s| s.busy) {
            return;
        }
        self.busy(true);
        self.message(progress);
        work(job, |app, result| {
            app.busy(false);
            app.cancel.replace(None);
            match result {
                Ok(status) => {
                    app.message("");
                    app.apply(status);
                }
                Err(e) => {
                    if app.get(|s| s.page) == Page::Code {
                        app.login("");
                    }
                    match &e {
                        // The reason of the service, or what to check when it knows none.
                        Fail::Problem(m) if !m.is_empty() => app.message(m),
                        Fail::Problem(_) => app.message(lost),
                        _ => {}
                    }
                    app.poll();
                }
            }
        });
    }
    fn sign_in_browser(&self) {
        if self.get(|s| s.busy) {
            return;
        }
        self.show_code("");
        let lost = L("浏览器登录未完成。请检查网络、登录码有效期和设备审批，然后重试。",
                     "Browser sign-in did not finish. Check your connection, code expiry and device approval, then retry.");
        self.connect("", lost, || {
            link::authorise()?;
            let failed = |_| Fail::Problem(L("后台服务已停止。", "The background service stopped.").into());
            let link = link::connect().map_err(failed)?;
            let other = link.try_clone().map_err(failed)?;
            post(move |app| drop(app.cancel.replace(Some(other))));
            link::browser(&link, &mut |reply| {
                let code = reply["code"].as_str().unwrap_or_default().to_string();
                post(move |app| app.show_code(&code));
            })
        });
    }
    fn show_code(&self, code: &str) {
        let url = format!("{SITE}/user/#/device");
        let (value, page) = (code.to_string(), url.clone());
        let copy = move || {
            super::clipboard(&value);
            app().message(L("登录码已复制。", "Code copied."));
        };
        let (again, address) = (copy.clone(), url.clone());
        let form = stack(vec![centered(L("通过浏览器登录", "Sign in with browser"), 24, Tint::Ink, true).any()]);
        if code.is_empty() {
            form.add(&centered(L("正在获取登录码…", "Requesting a sign-in code…"), 15, Tint::Muted, false).gap(18, 0));
        } else {
            [button(&centered(code, 30, Tint::Violet, true), "plain", copy).hint(L("复制登录码", "Copy code")).gap(18, 16).any(),
            centered(
                L("请在下面的网址输入登录码并确认登录，然后返回应用。登录码 5 分钟内有效，请勿发给他人。",
                  "Enter this code on the page below, approve sign-in, then return to the app. The code expires in 5 minutes. Keep it private."),
                15, Tint::Muted, false,
            ).any(),
            button(&centered(&url, 15, Tint::Ink, true), "plain", move || app().copy(&address)).hint(L("复制网址", "Copy URL")).gap(12, 18).any(),
            main_button(L("复制登录码并打开浏览器", "Copy code and open browser"), move || {
                again();
                app().open(&page);
            }).any()].iter().for_each(|w| form.add(w));
        }
        form.add(&soft_button(L("取消", "Cancel"), || {
                let app = app();
                app.base.set_sensitive(false);
                app.message(L("正在取消…", "Canceling…"));
                if let Some(link) = app.cancel.take() {
                    let _ = link.shutdown(Shutdown::Both);
                }
            }).gap(12, 0));
        self.login_page(Page::Code, None, form);
        // Everything else waits for the browser, but this page can be used.
        self.unlock();
        if !code.is_empty() {
            self.open(&url);
        }
    }
    /// Another administrator set the service up. This user may watch, but not change it.
    pub fn locked(&self) {
        let user = self.get(|s| s.status.user.clone());
        let form = stack(vec![
            centered(L("需要授权", "Permission needed"), 24, Tint::Ink, true).gap(24, 10).any(),
            centered(&hahascale::say!(
                "这台电脑已登录账号 {}。请让管理员授权当前系统用户使用。",
                "This computer is signed in as {}. An administrator must allow your user to control it.", user
            ), 15, Tint::Muted, false).gap(0, 24).any(),
            main_button(L("授权并打开", "Allow and open"), || {
                app().connect("", "", || {
                    link::authorise()?;
                    Ok(link::status())
                });
            }).gap(0, 24).any(),
        ]);
        self.login_page(Page::Locked, Some(bar(App::locked)), form);
    }
    pub fn choose_language(&self, value: &str) -> bool {
        let saved = text::choose(&self.folder, value);
        self.share_language();
        saved
    }
    /// Notes and paths come from the service, which uses the language of the last command.
    pub fn share_language(&self) {
        if self.get(|s| s.status.signed() && s.status.mine()) {
            let lang = text::language();
            work(move || link::ask(serde_json::json!({"do": "set", "lang": lang})), |app, _| app.poll());
        }
    }
}
