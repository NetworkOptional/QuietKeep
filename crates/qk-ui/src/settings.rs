use leptos::prelude::*;
use leptos::task::spawn_local;

use crate::{api, tauri};

const GITHUB: &str = "https://github.com/NetworkOptional/QuietKeep";
const WEBSITE: &str = "https://networkoptional.com/quietkeep/";

const INTERVALS: [(u32, &str); 8] = [
    (0, "Off"),
    (5, "Every 5 minutes"),
    (15, "Every 15 minutes"),
    (30, "Every 30 minutes"),
    (60, "Every hour"),
    (360, "Every 6 hours"),
    (720, "Every 12 hours"),
    (1440, "Every 24 hours"),
];

#[component]
pub fn SettingsPanel(refresh: Callback<()>) -> impl IntoView {
    let interval = RwSignal::new(0u32);
    let notice = RwSignal::new(None::<String>);
    let link_notice = RwSignal::new(None::<String>);
    let info = RwSignal::new(None::<tauri::AppInfo>);
    spawn_local(async move {
        if let Ok(i) = tauri::app_info().await {
            info.set(Some(i));
        }
    });
    spawn_local(async move {
        if let Ok(v) = api::get_scan_interval().await {
            interval.set(v);
        }
    });
    let update_interval = RwSignal::new(0u32);
    let update_state = RwSignal::new(None::<api::UpdateState>);
    let update_notice = RwSignal::new(None::<String>);
    let checking = RwSignal::new(false);
    let consent = RwSignal::new(None::<Option<bool>>);
    let ask_consent = RwSignal::new(false);
    spawn_local(async move {
        if let Ok(v) = api::get_update_check_interval().await {
            update_interval.set(v);
        }
        if let Ok(u) = api::get_update_state().await {
            update_state.set(Some(u));
        }
        if let Ok(c) = api::get_update_consent().await {
            consent.set(Some(c));
        }
    });
    let change_update = move |ev: leptos::ev::Event| {
        let Ok(minutes) = event_target_value(&ev).parse::<u32>() else { return };
        spawn_local(async move {
            match api::set_update_check_interval(minutes).await {
                Ok(v) => {
                    update_interval.set(v);
                    update_notice.set(Some("Saved.".into()));
                }
                Err(e) => update_notice.set(Some(e)),
            }
        })
    };
    let run_check = move || {
        checking.set(true);
        update_notice.set(None);
        spawn_local(async move {
            match api::check_updates_now().await {
                Ok(u) => update_state.set(Some(u)),
                Err(e) => update_notice.set(Some(e)),
            }
            checking.set(false);
        })
    };
    let check_now = move |_| {
        match consent.get() {
            Some(Some(true)) => run_check(),
            _ => ask_consent.set(true),
        }
    };
    let allow_checks = move |_| {
        ask_consent.set(false);
        spawn_local(async move {
            if api::set_update_consent(true).await.is_ok() {
                consent.set(Some(Some(true)));
                run_check();
            }
        })
    };
    let decline_checks = move |_| {
        ask_consent.set(false);
        spawn_local(async move {
            let _ = api::set_update_consent(false).await;
            consent.set(Some(Some(false)));
        })
    };
    let withdraw = move |_| {
        spawn_local(async move {
            if api::set_update_consent(false).await.is_ok() {
                consent.set(Some(Some(false)));
                update_interval.set(0);
                update_notice.set(Some("Network approval withdrawn. Automatic checks are off.".into()));
            }
        })
    };
    let change = move |ev: leptos::ev::Event| {
        let Ok(minutes) = event_target_value(&ev).parse::<u32>() else { return };
        spawn_local(async move {
            match api::set_scan_interval(minutes).await {
                Ok(v) => {
                    interval.set(v);
                    notice.set(Some("Saved.".into()));
                }
                Err(e) => notice.set(Some(e)),
            }
            refresh.run(());
        })
    };

    view! {
        <section class="card">
            <h2>"Scheduled scans"</h2>
            <p class="muted">
                "QuietKeep scans hosts with trusted keys in the background while it is open or in the tray. "
                "Scans are read-only and never apply updates."
            </p>
            <div class="field">
                <label for="scan-interval">"Scan interval"</label>
                <select id="scan-interval" on:change=change prop:value=move || interval.get().to_string()>
                    {INTERVALS
                        .into_iter()
                        .map(|(v, label)| view! { <option value=v.to_string()>{label}</option> })
                        .collect_view()}
                </select>
                <span class="muted">{move || notice.get().unwrap_or_default()}</span>
            </div>
        </section>
        <section class="card">
            <h2>"App updates"</h2>
            <p class="muted">
                "QuietKeep can tell you when a newer release exists. The check asks GitHub for the public "
                "release listing and nothing more: it never downloads, never installs and sends nothing about "
                "you or your hosts. Downloading, verifying the checksums and installing stay manual and "
                "deliberate, because an update channel that fetches code on its own is exactly how supply "
                "chain attacks succeed."
            </p>
            <div class="field">
                <label for="update-interval">"Automatic checks"</label>
                <select id="update-interval" on:change=change_update prop:value=move || update_interval.get().to_string()>
                    <option value="0">"Off, manual only"</option>
                    <option value="1440">"Once a day"</option>
                    <option value="10080">"Once a week"</option>
                </select>
                <span class="muted">{move || update_notice.get().unwrap_or_default()}</span>
            </div>
            <div class="field">
                <button class="btn" disabled=move || checking.get() on:click=check_now>
                    {move || if checking.get() { "Checking..." } else { "Check now" }}
                </button>
            </div>
            {move || update_state.get().map(|u| {
                let when = if u.checked_at > 0 {
                    crate::settings::fmt_ts(u.checked_at)
                } else {
                    "never".to_string()
                };
                view! {
                    <div>
                        {if let Some(err) = u.error.clone() {
                            view! { <p class="status-line bad">{format!("Last check failed: {err}")}</p> }.into_any()
                        } else if u.newer {
                            view! {
                                <p class="status-line warn">
                                    {format!("Version {} is available.", u.latest.clone().unwrap_or_default())}
                                    <button class="btn small primary" on:click=move |_| {
                                        if let Some(url) = u.url.clone() {
                                            spawn_local(async move {
                                                let _ = api::open_link(url).await;
                                            });
                                        }
                                    }>"View release"</button>
                                </p>
                            }.into_any()
                        } else if u.latest.is_some() {
                            view! { <p class="status-line ok">"QuietKeep is current."</p> }.into_any()
                        } else {
                            view! { <p class="status-line muted">"No check has run yet."</p> }.into_any()
                        }}
                        <p class="muted small">{format!("Last checked: {when}")}</p>
                    </div>
                }
            })}
            {move || match consent.get() {
                Some(Some(true)) => view! {
                    <p class="muted small">
                        "Network approval is given. "
                        <button class="btn small" on:click=withdraw>"Withdraw approval"</button>
                    </p>
                }.into_any(),
                Some(Some(false)) => view! {
                    <p class="muted small">"Network approval is declined. No check runs and nothing leaves this machine."</p>
                }.into_any(),
                _ => view! {
                    <p class="muted small">"No network approval yet. The first check asks before anything leaves this machine."</p>
                }.into_any(),
            }}
            {move || if update_interval.get() > 0 && consent.get() != Some(Some(true)) {
                view! { <p class="status-line warn">"Automatic checks are set but cannot run without network approval."</p> }.into_any()
            } else {
                view! {}.into_any()
            }}
        </section>
        <Show when=move || ask_consent.get()>
            <div class="modal-backdrop">
                <div class="modal">
                    <h2>"Allow update checks?"</h2>
                    <p>
                        "Checking for updates makes one plain HTTPS request to GitHub for the public release "
                        "listing. Nothing else leaves this machine: no identifiers, no counters, nothing about "
                        "your hosts. This is the only network traffic QuietKeep ever initiates for itself and it "
                        "never downloads or installs anything."
                    </p>
                    <p>
                        "Allowing covers the button and the automatic timer if you enable one. You can withdraw "
                        "approval here at any time, which also turns automatic checks off."
                    </p>
                    <div class="modal-actions">
                        <button class="btn" on:click=decline_checks>"No thanks"</button>
                        <button class="btn primary" on:click=allow_checks>"Allow update checks"</button>
                    </div>
                </div>
            </div>
        </Show>
        <crate::layout::PanelLayoutCard />
        <section class="card">
            <h2>"About QuietKeep"</h2>
            {move || info.get().map(|i| view! {
                <table class="table about">
                    <tbody>
                        <tr><th>"Version"</th><td class="mono">{format!("{} {}", i.name, i.version)}</td></tr>
                        <tr><th>"Build"</th><td class="mono">{i.commit}</td></tr>
                        <tr><th>"Platform"</th><td class="mono">{i.platform}</td></tr>
                        <tr><th>"App ID"</th><td class="mono">{i.identifier}</td></tr>
                        <tr><th>"Data folder"</th><td class="mono">{i.data_dir}</td></tr>
                        <tr><th>"Database schema"</th><td class="mono">{i.schema_version.to_string()}</td></tr>
                        <tr><th>"Identity"</th><td>{i.key_protection}</td></tr>
                        <tr><th>"License"</th><td>"GPL-3.0-or-later. Copyright (C) 2026 Dennis Ayotte"</td></tr>
                    </tbody>
                </table>
            })}
            <div class="actions about-links">
                <button
                    class="btn"
                    title=GITHUB
                    on:click=move |_| {
                        spawn_local(async move {
                            link_notice.set(None);
                            if let Err(e) = api::open_link(GITHUB).await {
                                link_notice.set(Some(format!("Could not open the GitHub page: {e}")));
                            }
                        })
                    }
                >
                    "Open the GitHub page"
                </button>
                <button
                    class="btn"
                    title=WEBSITE
                    on:click=move |_| {
                        spawn_local(async move {
                            link_notice.set(None);
                            if let Err(e) = api::open_link(WEBSITE).await {
                                link_notice.set(Some(format!("Could not open the website: {e}")));
                            }
                        })
                    }
                >
                    "Open the website"
                </button>
            </div>
            <p class="muted small">{move || link_notice.get().unwrap_or_default()}</p>
            <p class="muted">
                "QuietKeep runs entirely on this computer. It opens no network port, sends no telemetry and only connects to the hosts you add. "
                "Downloads from cisa.gov happen only after you allow them."
            </p>
        </section>
    }
}

/// Short readable timestamp for the settings page.
pub(crate) fn fmt_ts(ts: i64) -> String {
    let secs = ts.max(0) as u64;
    let days = secs / 86400;
    let rem = secs % 86400;
    // civil date from days since epoch
    let mut z = days as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    z = 0;
    let _ = z;
    let h = rem / 3600;
    let min = (rem % 3600) / 60;
    format!("{y:04}-{m:02}-{d:02} {h:02}:{min:02} UTC")
}
