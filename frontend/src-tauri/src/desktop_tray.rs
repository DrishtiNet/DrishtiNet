//! [INPUT]: Uses the bundled icon, the native main window, monitoring actions, and approved rollback release IDs.
//! [OUTPUT]: Installs the native tray, updates monitoring visibility, and activates the existing window for duplicate launches.
//! [POS]: Publishes monitoring status, dispatches approved capture and V2 replay selections, and routes quit through the application lifecycle.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::io;

use tauri::{
    async_runtime,
    menu::{Menu, MenuItem, Submenu},
    tray::{TrayIcon, TrayIconBuilder},
    Manager, WebviewWindow, Wry,
};

use crate::{
    rollback_capture_action,
    rollback_trust::{approved_release, approved_release_ids},
};

const OPEN: &str = "desktop-tray-open";
const PAUSE: &str = "desktop-tray-pause-monitoring";
const QUIT: &str = "desktop-tray-quit";
const REPLAY_PREFIX: &str = "desktop-tray-replay-release-";
const ROLLBACK_RELEASE_PREFIX: &str = "desktop-tray-rollback-release-";

#[derive(Clone, Copy)]
pub enum TrayMonitoringStatus {
    Off,
    Active,
    Paused,
}

impl TrayMonitoringStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Off => "Monitoring off",
            Self::Active => "Monitoring active",
            Self::Paused => "Monitoring paused",
        }
    }
}

#[derive(Clone)]
struct MonitoringTray {
    icon: TrayIcon,
    status: MenuItem<Wry>,
    pause: MenuItem<Wry>,
}

impl MonitoringTray {
    fn update(&self, status: TrayMonitoringStatus) -> tauri::Result<()> {
        let active = matches!(status, TrayMonitoringStatus::Active);
        self.status.set_text(status.label())?;
        self.pause.set_enabled(active)?;
        self.icon.set_title(active.then_some("Monitoring"))
    }
}

pub fn install_tray(
    app: &tauri::App,
    pause_monitoring: impl Fn(&tauri::AppHandle) + Send + Sync + 'static,
) -> tauri::Result<()> {
    let icon = app
        .default_window_icon()
        .ok_or_else(|| io::Error::other("Bundled application icon is missing"))?;
    let open = MenuItem::with_id(app, OPEN, "Open DrishtiNet", true, None::<&str>)?;
    let status = MenuItem::new(app, TrayMonitoringStatus::Off.label(), false, None::<&str>)?;
    let pause = MenuItem::with_id(app, PAUSE, "Pause monitoring", false, None::<&str>)?;
    let quit = MenuItem::with_id(app, QUIT, "Quit DrishtiNet", true, None::<&str>)?;
    let mut releases = approved_release_ids().peekable();
    let rollback = Submenu::new(app, "Create encrypted rollback copy", releases.peek().is_some())?;
    for release_id in releases {
        let release = MenuItem::with_id(
            app,
            format!("{ROLLBACK_RELEASE_PREFIX}{release_id}"),
            release_id,
            true,
            None::<&str>,
        )?;
        rollback.append(&release)?;
    }
    let mut supported = approved_release_ids().filter(|id| {
        approved_release(id).is_ok_and(|release| release.capture_protocol_version() == 3)
    }).peekable();
    let replay = Submenu::new(app, "Replay verified rollback set", supported.peek().is_some())?;
    for id in supported {
        replay.append(&MenuItem::with_id(app, format!("{REPLAY_PREFIX}{id}"), id, true, None::<&str>)?)?;
    }
    let menu = Menu::with_items(app, &[&open, &status, &pause, &rollback, &replay, &quit])?;
    let pause_item = pause.clone();

    let icon = TrayIconBuilder::with_id("desktop-tray")
        .icon(icon.clone())
        .tooltip("DrishtiNet")
        .menu(&menu)
        .on_menu_event(move |app, event| match event.id().as_ref() {
            OPEN => {
                if let Some(window) = app.get_webview_window("main") {
                    focus_main_window(&window);
                }
            }
            PAUSE if pause_item.is_enabled().unwrap_or(false) => pause_monitoring(app),
            QUIT => app.exit(0),
            id if id.starts_with(REPLAY_PREFIX) => {
                if let Ok(release) = approved_release(&id[REPLAY_PREFIX.len()..]) {
                    if release.capture_protocol_version() == 3 {
                        if let Some(window) = app.get_webview_window("main") {
                            focus_main_window(&window);
                            rollback_capture_action::start_replay(window, release.approval().release_id);
                        }
                    }
                }
            }
            id => {
                let Some(release) = id
                    .strip_prefix(ROLLBACK_RELEASE_PREFIX)
                    .and_then(|release_id| approved_release(release_id).ok())
                else {
                    return;
                };
                if let Some(window) = app.get_webview_window("main") {
                    focus_main_window(&window);
                    rollback_capture_action::start(window, release.approval().release_id);
                }
            }
        })
        .build(app)?;
    app.manage(MonitoringTray {
        icon,
        status,
        pause,
    });
    Ok(())
}

pub fn update_monitoring_status(
    app: &tauri::AppHandle,
    status: TrayMonitoringStatus,
) -> tauri::Result<()> {
    request_monitoring_status(app, status).map(|_| ())
}

pub(crate) fn request_monitoring_status(
    app: &tauri::AppHandle,
    status: TrayMonitoringStatus,
) -> tauri::Result<async_runtime::Receiver<bool>> {
    let tray = app
        .try_state::<MonitoringTray>()
        .ok_or_else(|| io::Error::other("Monitoring tray is not installed"))?
        .inner()
        .clone();
    let (completed, acknowledgement) = async_runtime::channel(1);
    app.run_on_main_thread(move || {
        let updated = tray.update(status).is_ok();
        if !updated {
            eprintln!("DrishtiNet: Could not update monitoring tray");
        }
        let _ = completed.try_send(updated);
    })?;
    Ok(acknowledgement)
}

pub(crate) fn focus_main_window(window: &WebviewWindow) {
    let _ = window.unminimize();
    let _ = window.show();
    if window.set_focus().is_ok() {
        eprintln!("DrishtiNet: Activated existing window");
    }
}
