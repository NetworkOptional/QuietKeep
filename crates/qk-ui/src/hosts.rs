use leptos::prelude::*;
use leptos::task::spawn_local;

use crate::api::{self, Host, HostKeyProbe, ImportReport};

#[component]
pub fn HostsPanel(hosts: RwSignal<Vec<Host>>, refresh: Callback<()>) -> impl IntoView {
    let preview = RwSignal::new(None::<ImportReport>);
    let notice = RwSignal::new(None::<String>);
    let pending_delete = RwSignal::new(None::<Host>);
    let editing = RwSignal::new(None::<Host>);
    let adding = RwSignal::new(false);
    let delete_typed = RwSignal::new(String::new());
    let probe = RwSignal::new(None::<(Host, HostKeyProbe)>);
    let busy = RwSignal::new(None::<i64>);
    let enrolling = RwSignal::new(None::<Host>);
    let scan_busy = RwSignal::new(false);
    let selected = RwSignal::new(std::collections::BTreeSet::<i64>::new());
    let bulk_pending = RwSignal::new(None::<Vec<i64>>);
    let delete_all_pending = RwSignal::new(false);

    let verify = move |h: Host| {
        busy.set(Some(h.id));
        spawn_local(async move {
            match api::probe_host_key(h.id).await {
                Ok(p) => probe.set(Some((h, p))),
                Err(e) => notice.set(Some(format!("{}: {e}", h.spec.name))),
            }
            busy.set(None);
        })
    };
    let confirm_trust = move |_| {
        let Some((h, p)) = probe.get_untracked() else { return };
        probe.set(None);
        spawn_local(async move {
            match api::trust_host_key(h.id, p.fingerprint.clone()).await {
                Ok(_) => {
                    notice.set(Some(format!("Trusted the host key for {}.", h.spec.name)));
                    if !h.access_ok {
                        enrolling.set(Some(h.clone()));
                    }
                }
                Err(e) => notice.set(Some(format!("{}: {e}", h.spec.name))),
            }
            refresh.run(());
        })
    };
    let test = move |h: Host| {
        busy.set(Some(h.id));
        spawn_local(async move {
            match api::test_connection(h.id).await {
                Ok(system) => notice.set(Some(format!("{}: connected ({system}).", h.spec.name))),
                Err(e) => notice.set(Some(format!("{}: {e}", h.spec.name))),
            }
            busy.set(None);
            refresh.run(());
        })
    };
    let start_import = move |_| {
        spawn_local(async move {
            match api::pick_import_csv().await {
                Ok(report) => preview.set(report),
                Err(e) => notice.set(Some(format!("Import failed: {e}"))),
            }
        })
    };
    let confirm_import = move |_| {
        let Some(report) = preview.get_untracked() else { return };
        preview.set(None);
        spawn_local(async move {
            match api::commit_import(report.hosts).await {
                Ok(n) => notice.set(Some(format!("Imported {n} hosts."))),
                Err(e) => notice.set(Some(format!("Import failed: {e}"))),
            }
            refresh.run(());
        })
    };
    let export = move |_| {
        spawn_local(async move {
            match api::export_hosts_csv().await {
                Ok(Some(n)) => notice.set(Some(format!("Exported {n} hosts."))),
                Ok(None) => {}
                Err(e) => notice.set(Some(format!("Export failed: {e}"))),
            }
        })
    };
    let confirm_delete = move |_| {
        let Some(host) = pending_delete.get_untracked() else { return };
        pending_delete.set(None);
        selected.update(|s| {
            s.remove(&host.id);
        });
        let name = host.spec.name.clone();
        spawn_local(async move {
            match api::delete_host(host.id).await {
                Ok(_) => notice.set(Some(format!("Removed {name}."))),
                Err(e) => notice.set(Some(format!("Delete failed: {e}"))),
            }
            refresh.run(());
        })
    };

    let toggle_select = move |id: i64| {
        selected.update(|s| {
            if !s.insert(id) {
                s.remove(&id);
            }
        });
    };
    let toggle_select_all = move |_| {
        let all: Vec<i64> = hosts.get_untracked().iter().map(|h| h.id).collect();
        selected.update(|s| {
            if !all.is_empty() && s.len() == all.len() {
                s.clear();
            } else {
                *s = all.iter().copied().collect();
            }
        });
    };
    let confirm_bulk = move |_| {
        let Some(ids) = bulk_pending.get_untracked() else { return };
        bulk_pending.set(None);
        delete_typed.set(String::new());
        spawn_local(async move {
            match api::delete_hosts(ids).await {
                Ok(n) => notice.set(Some(format!("Deleted {n} hosts."))),
                Err(e) => notice.set(Some(format!("Delete failed: {e}"))),
            }
            selected.set(std::collections::BTreeSet::new());
            refresh.run(());
        })
    };
    let confirm_delete_all = move |_| {
        delete_all_pending.set(false);
        delete_typed.set(String::new());
        let ids: Vec<i64> = hosts.get_untracked().iter().map(|h| h.id).collect();
        spawn_local(async move {
            match api::delete_hosts(ids).await {
                Ok(n) => notice.set(Some(format!("Deleted all {n} hosts."))),
                Err(e) => notice.set(Some(format!("Delete failed: {e}"))),
            }
            selected.set(std::collections::BTreeSet::new());
            refresh.run(());
        })
    };

    let scan_all = move |_| {
        scan_busy.set(true);
        notice.set(Some("Scanning trusted hosts...".into()));
        spawn_local(async move {
            match api::scan_all().await {
                Ok(s) => notice.set(Some(format!(
                    "Scanned {} hosts. {} failed, {} skipped because their key is not verified.",
                    s.scanned, s.failed, s.skipped
                ))),
                Err(e) => notice.set(Some(e)),
            }
            scan_busy.set(false);
            refresh.run(());
        })
    };

    view! {
        <Show when=move || adding.get()>
            <AddHostDialog open=adding on_added=refresh />
        </Show>
        {move || editing.get().map(|h| view! { <EditHostDialog host=h open=editing on_saved=refresh /> })}
        {move || enrolling.get().map(|h| view! { <EnrollDialog host=h open=enrolling notice=notice on_done=refresh /> })}
        <div class="toolbar">
            <button class="btn primary" on:click=move |_| adding.set(true)>"Add host"</button>
            <button class="btn primary" on:click=start_import>"Import CSV"</button>
            <button class="btn" on:click=export disabled=move || hosts.with(|h| h.is_empty())>
                "Export CSV"
            </button>
            <button class="btn" on:click=scan_all disabled=move || scan_busy.get()>
                {move || if scan_busy.get() { "Scanning..." } else { "Scan trusted hosts" }}
            </button>
            <button class="btn danger" disabled=move || selected.with(|s| s.is_empty())
                on:click=move |_| {
                    delete_typed.set(String::new());
                    bulk_pending.set(Some(selected.get_untracked().iter().copied().collect()));
                }>
                {move || format!("Delete selected ({})", selected.with(|s| s.len()))}
            </button>
            <button class="btn subtle" disabled=move || hosts.with(|h| h.is_empty())
                title="Removes every host from QuietKeep"
                on:click=move |_| { delete_typed.set(String::new()); delete_all_pending.set(true); }>
                "Delete all hosts"
            </button>
            <span class="muted">{move || notice.get().unwrap_or_default()}</span>
        </div>

        <Show
            when=move || hosts.with(|h| !h.is_empty())
            fallback=|| view! {
                <section class="card">
                    <p class="muted">"No hosts yet. Import a CSV exported from QuietKeep to get started."</p>
                </section>
            }
        >
            <table class="table">
                <thead>
                    <tr>
                        <th>
                            <input type="checkbox" title="Select all hosts"
                                prop:checked=move || {
                                    let n = hosts.with(|h| h.len());
                                    n > 0 && selected.with(|s| s.len() == n)
                                }
                                on:click=toggle_select_all />
                        </th>
                        <th>"Name"</th>
                        <th>"Address"</th>
                        <th>"OS"</th>
                        <th>"Patching"</th>
                        <th>"Docker"</th>
                        <th>"Agent installed"</th>
                        <th>"Host key"</th>
                        <th></th>
                    </tr>
                </thead>
                <tbody>
                    <For each=move || hosts.get() key=|h| (h.id, h.host_key.clone(), h.access_ok, h.agent_detected, h.agent_version.clone()) let:host>
                        {
                            let h = host.clone();
                            let h_ssh = host.clone();
                            let id = host.id;
                            let trusted = host.host_key_trusted;
                            view! {
                                <tr>
                                    <td>
                                        <input type="checkbox"
                                            prop:checked=move || selected.with(|s| s.contains(&id))
                                            on:click=move |_| toggle_select(id) />
                                    </td>
                                    <td title=format!("Agent on port 9844")>{host.spec.name.clone()}</td>
                                    <td class="mono">{host.spec.address.clone()}</td>
                                    <td title=format!("Package manager: {}", host.spec.os_type)>
                                        {os_label(host.os_name.as_deref(), &host.spec.os_type)}
                                    </td>
                                    <td>{if host.spec.is_patch_target { "Yes" } else { "Monitor only" }}</td>
                                    <td>{if host.spec.has_docker { "Yes" } else { "No" }}</td>
                                    <td>
                                        {if host.agent_detected {
                                            match host.agent_version.clone() {
                                                Some(v) => view! { <span class="pill ok" title="Agent version reported in the last scan">{format!("Yes, v{v}")}</span> }.into_any(),
                                                None => view! { <span class="pill ok">"Yes"</span> }.into_any(),
                                            }
                                        } else {
                                            view! { <span class="pill warn">"No"</span> }.into_any()
                                        }}
                                    </td>
                                    <td>
                                        {if host.host_key_trusted {
                                            view! { <span class="pill ok">"Trusted"</span> }
                                        } else {
                                            view! { <span class="pill warn">"Not verified"</span> }
                                        }}
                                    </td>
                                    <td class="actions">
                                        {if trusted && h_ssh.access_ok {
                                            view! {
                                                <button class="btn small" disabled=move || busy.get() == Some(id)
                                                    on:click={let h = h_ssh.clone(); move |_| test(h.clone())}>"Test"</button>
                                                <button class="btn small" disabled=true title="QuietKeep's key works on this host">"Access ready"</button>
                                                <button class="btn small subtle" disabled=move || busy.get() == Some(id)
                                                    title="Reads the host's key again so you can approve it if it changed"
                                                    on:click={let h = h_ssh.clone(); move |_| verify(h.clone())}>"Verify key"</button>
                                            }.into_any()
                                        } else if trusted {
                                            view! {
                                                <button class="btn small" disabled=move || busy.get() == Some(id)
                                                    on:click={let h = h_ssh.clone(); move |_| test(h.clone())}>"Test"</button>
                                                {if h.access_ok {
                                                    view! { <button class="btn small" disabled=true title="QuietKeep is paired with the agent on this host">"Access ready"</button> }.into_any()
                                                } else {
                                                    view! {
                                                        <button class="btn small primary" disabled=move || busy.get() == Some(id)
                                                            title="Pairs QuietKeep with the agent using its one-time token"
                                                            on:click={let h = h_ssh.clone(); move |_| enrolling.set(Some(h.clone()))}>"Enroll"</button>
                                                    }.into_any()
                                                }}
                                                <button class="btn small subtle" disabled=move || busy.get() == Some(id)
                                                    title="Reads the host's key again so you can approve it if it changed"
                                                    on:click={let h = h_ssh.clone(); move |_| verify(h.clone())}>"Verify key"</button>
                                            }.into_any()
                                        } else {
                                            view! {
                                                <button class="btn small primary" disabled=move || busy.get() == Some(id)
                                                    title="Checks the agent's fingerprint so you can trust it, then enrolls"
                                                    on:click={let h = h_ssh.clone(); move |_| verify(h.clone())}>"Verify key"</button>
                                            }.into_any()
                                        }}
                                        <button class="btn small subtle" disabled=move || busy.get() == Some(id)
                                            on:click={let h = h_ssh.clone(); move |_| editing.set(Some(h.clone()))}>
                                            "Edit"
                                        </button>
                                        <button class="btn small subtle" on:click=move |_| { delete_typed.set(String::new()); pending_delete.set(Some(h.clone())); }>
                                            "Delete host"
                                        </button>
                                    </td>
                                </tr>
                            }
                        }
                    </For>
                </tbody>
            </table>
        </Show>

        <Show when=move || preview.with(|p| p.is_some())>
            <div class="modal-backdrop">
                <div class="modal">
                    <h2>"Import hosts"</h2>
                    {move || preview.get().map(|r| {
                        let count = r.hosts.len();
                        view! {
                            <p>{format!("{} new hosts ready to import.", count)}</p>
                            <Show when={let d = r.duplicates.len(); move || d > 0}>
                                <p class="muted">{format!("{} already exist and will be skipped.", r.duplicates.len())}</p>
                            </Show>
                            <Show when={let e = r.errors.len(); move || e > 0}>
                                <p class="error">{format!("{} rows have errors and will be skipped:", r.errors.len())}</p>
                                <ul class="errors">
                                    {r.errors.iter().map(|e| view! { <li>{format!("Line {}: {}", e.line, e.message)}</li> }).collect_view()}
                                </ul>
                            </Show>
                            <p class="muted">"Imported hosts start unverified. QuietKeep asks you to confirm each host key on first connection."</p>
                            <div class="modal-actions">
                                <button class="btn" on:click=move |_| preview.set(None)>"Cancel"</button>
                                <button class="btn primary" disabled=count == 0 on:click=confirm_import>
                                    {format!("Import {count} hosts")}
                                </button>
                            </div>
                        }
                    })}
                </div>
            </div>
        </Show>

        <Show when=move || probe.with(|p| p.is_some())>
            <div class="modal-backdrop">
                <div class="modal">
                    <h2>"Verify host key"</h2>
                    {move || probe.get().map(|(h, p)| {
                        view! {
                        <p>{format!("{} ({}) presented its agent identity key:", h.spec.name, h.spec.address)}</p>
                        <p class="fingerprint mono">{format!("{} {}", p.algorithm, p.fingerprint).trim().to_string()}</p>
                        {p.changed_from.clone().map(|old| view! {
                            <p class="error">{format!(
                                "This key is different from the one you trusted before ({old}). Only continue if you rebuilt or reinstalled this host or you know why the key changed."
                            )}</p>
                        })}
                        {if h.access_ok {
                            view! { <p>"QuietKeep is already paired with the agent on this host, so trusting the new key is all that is needed."</p> }.into_any()
                        } else {
                            view! { <p>"Click Trust, then enroll: enter the one-time enrollment token shown when the agent was installed on this host."</p> }.into_any()
                        }}
                        <details class="muted">
                            <summary>"Optional: check the fingerprint yourself"</summary>
                            <p>"On the host, run this as root and compare:"</p>
                            <p class="fingerprint mono">"cat /etc/quietkeep-agent/fingerprint"</p>
                        </details>
                        }
                    })}
                    <div class="modal-actions">
                        <button class="btn" on:click=move |_| probe.set(None)>"Cancel"</button>
                        <button class="btn primary" on:click=confirm_trust>{move || probe.get().map(|(h, _)| if h.access_ok { "Trust new key" } else { "Trust" }).unwrap_or("Trust")}</button>
                    </div>
                </div>
            </div>
        </Show>

        <Show when=move || pending_delete.with(|p| p.is_some())>
            <div class="modal-backdrop">
                <div class="modal">
                    <h2>"Remove host"</h2>
                    <p>{move || pending_delete.get().map(|h| format!("Remove {} from QuietKeep? Its trusted key and scan results are deleted. History stays in the activity log. Type the host name to confirm.", h.spec.name))}</p>
                    <input class="search" type="text" autocomplete="off" placeholder="Host name"
                        prop:value=move || delete_typed.get()
                        on:input=move |ev| delete_typed.set(event_target_value(&ev)) />
                    <div class="modal-actions">
                        <button class="btn" on:click=move |_| pending_delete.set(None)>"Cancel"</button>
                        <button class="btn danger"
                            disabled=move || pending_delete.with(|h| h.as_ref().map(|h| h.spec.name != delete_typed.get()).unwrap_or(true))
                            on:click=confirm_delete>"Delete host"</button>
                    </div>
                </div>
            </div>
        </Show>

        <Show when=move || bulk_pending.with(|p| p.is_some())>
            <div class="modal-backdrop">
                <div class="modal">
                    <h2>"Remove hosts"</h2>
                    <p>{move || bulk_pending.get().map(|ids| format!("Remove {} hosts from QuietKeep? Their trusted keys and scan results are deleted. History stays in the activity log. Type delete to confirm.", ids.len())).unwrap_or_default()}</p>
                    <input class="search" type="text" autocomplete="off" placeholder="delete"
                        prop:value=move || delete_typed.get()
                        on:input=move |ev| delete_typed.set(event_target_value(&ev)) />
                    <div class="modal-actions">
                        <button class="btn" on:click=move |_| bulk_pending.set(None)>"Cancel"</button>
                        <button class="btn danger"
                            disabled=move || delete_typed.get() != "delete"
                            on:click=confirm_bulk>"Delete hosts"</button>
                    </div>
                </div>
            </div>
        </Show>

        <Show when=move || delete_all_pending.get()>
            <div class="modal-backdrop">
                <div class="modal">
                    <h2>"Remove every host"</h2>
                    <p>{move || format!("This removes all {} hosts from QuietKeep. Their trusted keys and scan results are deleted and every host has to be added and enrolled again to be managed. History stays in the activity log. Type delete all to confirm.", hosts.with(|h| h.len()))}</p>
                    <input class="search" type="text" autocomplete="off" placeholder="delete all"
                        prop:value=move || delete_typed.get()
                        on:input=move |ev| delete_typed.set(event_target_value(&ev)) />
                    <div class="modal-actions">
                        <button class="btn" on:click=move |_| delete_all_pending.set(false)>"Cancel"</button>
                        <button class="btn danger"
                            disabled=move || delete_typed.get() != "delete all"
                            on:click=confirm_delete_all>"Delete all hosts"</button>
                    </div>
                </div>
            </div>
        </Show>
    }
}

/// Turns an os-release name into a short label, such as "Debian 13" or "Ubuntu 26.04 LTS".
pub(crate) fn os_label(os_name: Option<&str>, os_type: &str) -> String {
    match os_name.map(str::trim).filter(|n| !n.is_empty()) {
        Some(name) => {
            let mut label = name.replace(" GNU/Linux", "");
            if let Some(i) = label.find(" (") {
                if label.ends_with(')') {
                    label.truncate(i);
                }
            }
            label
        }
        None => match os_type {
            "apt" => "Debian or Ubuntu".into(),
            "kali" => "Kali".into(),
            "pacman" => "Arch".into(),
            "proxmox" => "Proxmox".into(),
            other => other.into(),
        },
    }
}

#[component]
fn AddHostDialog(open: RwSignal<bool>, on_added: Callback<()>) -> impl IntoView {
    let name = RwSignal::new(String::new());
    let address = RwSignal::new(String::new());
    let os_type = RwSignal::new("apt".to_string());
    let patch = RwSignal::new(true);
    let docker = RwSignal::new(false);
    let error = RwSignal::new(None::<String>);
    let saving = RwSignal::new(false);
    let incomplete = move || {
        name.with(|v| v.trim().is_empty()) || address.with(|v| v.trim().is_empty())
    };
    let save = move |_| {
        let spec = api::HostSpec {
            name: name.get_untracked().trim().to_string(),
            address: address.get_untracked().trim().to_string(),
            username: "agent".to_string(),
            os_type: os_type.get_untracked(),
            is_patch_target: patch.get_untracked(),
            has_docker: docker.get_untracked(),
            transport: "agent".to_string(),
        };
        saving.set(true);
        spawn_local(async move {
            match api::add_host(spec).await {
                Ok(_) => {
                    open.set(false);
                    on_added.run(());
                }
                Err(e) => error.set(Some(e)),
            }
            saving.set(false);
        })
    };
    view! {
        <div class="modal-backdrop">
            <div class="modal">
                <h2>"Add host"</h2>
                <p class="muted small">"QuietKeep saves the host and does not connect yet. Install the agent on the host, then verify its key and enroll from the host list."</p>
                <div class="form-grid">
                    <label for="add-name">"Name"</label>
                    <input id="add-name" type="text" autofocus placeholder="svc-example" prop:value=move || name.get()
                        on:input=move |ev| name.set(event_target_value(&ev)) />
                    <label for="add-address">"Address"</label>
                    <input id="add-address" type="text" placeholder="192.0.2.10 or host.lan" prop:value=move || address.get()
                        on:input=move |ev| address.set(event_target_value(&ev)) />
                    <label for="add-os">"Package manager"</label>
                    <select id="add-os" prop:value=move || os_type.get() on:change=move |ev| os_type.set(event_target_value(&ev))>
                        <option value="apt">"Debian or Ubuntu (apt)"</option>
                        <option value="kali">"Kali (apt)"</option>
                        <option value="proxmox">"Proxmox"</option>
                        <option value="pacman">"Arch (pacman)"</option>
                    </select>
                </div>
                <label class="check"><input type="checkbox" prop:checked=move || patch.get()
                    on:change=move |ev| patch.set(event_target_checked(&ev)) />" Patch this host (otherwise monitor only)"</label>
                <label class="check"><input type="checkbox" prop:checked=move || docker.get()
                    on:change=move |ev| docker.set(event_target_checked(&ev)) />" Runs Docker"</label>
                {move || error.get().map(|e| view! { <p class="error">{e}</p> })}
                <div class="modal-actions">
                    <button class="btn" on:click=move |_| open.set(false)>"Cancel"</button>
                    <button class="btn primary" on:click=save
                        disabled=move || saving.get() || incomplete()
                        title=move || if incomplete() { "Fill in name and address" } else { "" }>"Add host"</button>
                </div>
            </div>
        </div>
    }
}

#[component]
fn EditHostDialog(host: Host, open: RwSignal<Option<Host>>, on_saved: Callback<()>) -> impl IntoView {
    let id = host.id;
    let name = RwSignal::new(host.spec.name.clone());
    let address = RwSignal::new(host.spec.address.clone());
    let os_type = RwSignal::new(host.spec.os_type.clone());
    let patch = RwSignal::new(host.spec.is_patch_target);
    let docker = RwSignal::new(host.spec.has_docker);
    let error = RwSignal::new(None::<String>);
    let saving = RwSignal::new(false);
    let incomplete = move || {
        name.with(|v| v.trim().is_empty()) || address.with(|v| v.trim().is_empty())
    };
    let save = move |_| {
        let spec = api::HostSpec {
            name: name.get_untracked().trim().to_string(),
            address: address.get_untracked().trim().to_string(),
            username: "agent".to_string(),
            os_type: os_type.get_untracked(),
            is_patch_target: patch.get_untracked(),
            has_docker: docker.get_untracked(),
            transport: "agent".to_string(),
        };
        saving.set(true);
        spawn_local(async move {
            match api::update_host(id, spec).await {
                Ok(_) => {
                    open.set(None);
                    on_saved.run(());
                }
                Err(e) => error.set(Some(e)),
            }
            saving.set(false);
        })
    };
    view! {
        <div class="modal-backdrop">
            <div class="modal">
                <h2>{format!("Edit {}", host.spec.name)}</h2>
                <p class="muted small">"The trusted key, access and scan history are kept. If the host at a new address presents a different key, verify it again from the host list."</p>
                <div class="form-grid">
                    <label for="edit-name">"Name"</label>
                    <input id="edit-name" type="text" autofocus prop:value=move || name.get()
                        on:input=move |ev| name.set(event_target_value(&ev)) />
                    <label for="edit-address">"Address"</label>
                    <input id="edit-address" type="text" prop:value=move || address.get()
                        on:input=move |ev| address.set(event_target_value(&ev)) />
                    <label for="edit-os">"Package manager"</label>
                    <select id="edit-os" prop:value=move || os_type.get() on:change=move |ev| os_type.set(event_target_value(&ev))>
                        <option value="apt">"Debian or Ubuntu (apt)"</option>
                        <option value="kali">"Kali (apt)"</option>
                        <option value="proxmox">"Proxmox"</option>
                        <option value="pacman">"Arch (pacman)"</option>
                    </select>
                </div>
                <label class="check"><input type="checkbox" prop:checked=move || patch.get()
                    on:change=move |ev| patch.set(event_target_checked(&ev)) />" Patch this host (otherwise monitor only)"</label>
                <label class="check"><input type="checkbox" prop:checked=move || docker.get()
                    on:change=move |ev| docker.set(event_target_checked(&ev)) />" Runs Docker"</label>
                {move || error.get().map(|e| view! { <p class="error">{e}</p> })}
                <div class="modal-actions">
                    <button class="btn" on:click=move |_| open.set(None)>"Cancel"</button>
                    <button class="btn primary" on:click=save
                        disabled=move || saving.get() || incomplete()
                        title=move || if incomplete() { "Fill in name and address" } else { "" }>"Save changes"</button>
                </div>
            </div>
        </div>
    }
}

/// Pairs with an agent using the one-time token shown at install.
#[component]
fn EnrollDialog(host: Host, open: RwSignal<Option<Host>>, notice: RwSignal<Option<String>>, on_done: Callback<()>) -> impl IntoView {
    let token = RwSignal::new(String::new());
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let id = host.id;
    let save = move |_| {
        busy.set(true);
        error.set(None);
        let t = token.get_untracked();
        spawn_local(async move {
            match api::enroll_agent(id, t).await {
                Ok(_) => {
                    open.set(None);
                    notice.set(Some("Enrolled with the agent. Test the connection to confirm.".to_string()));
                }
                Err(e) => error.set(Some(e)),
            }
            busy.set(false);
            on_done.run(());
        })
    };
    view! {
        <div class="modal-backdrop">
            <div class="modal">
                <h2>{format!("Enroll with the agent on {}", host.spec.name)}</h2>
                <p class="muted small">"Enter the one-time token the agent printed when it was installed. After pairing the token is deleted and only QuietKeep's pinned key is accepted."</p>
                <div class="form-grid">
                    <label for="enroll-token">"Token"</label>
                    <input id="enroll-token" type="text" autofocus placeholder="XXXX-XXXX" prop:value=move || token.get()
                        on:input=move |ev| token.set(event_target_value(&ev)) />
                </div>
                {move || error.get().map(|e| view! { <p class="error">{e}</p> })}
                <div class="modal-actions">
                    <button class="btn" on:click=move |_| open.set(None)>"Cancel"</button>
                    <button class="btn primary" on:click=save
                        disabled=move || busy.get() || token.with(|t| t.trim().is_empty())
                        title=move || if token.with(|t| t.trim().is_empty()) { "Enter the token" } else { "" }>
                        {move || if busy.get() { "Enrolling..." } else { "Enroll" }}
                    </button>
                </div>
            </div>
        </div>
    }
}
