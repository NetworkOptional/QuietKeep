use leptos::prelude::*;
use leptos::task::spawn_local;

use crate::api::{self, HostMetrics, MetricSample};

const W: f64 = 140.0;
const H: f64 = 30.0;

fn points(samples: &[MetricSample], value: fn(&MetricSample) -> f64, max: f64) -> String {
    let (Some(first), Some(last)) = (samples.first(), samples.last()) else { return String::new() };
    let span = (last.at - first.at).max(1) as f64;
    samples
        .iter()
        .map(|s| {
            let x = if samples.len() == 1 { W } else { (s.at - first.at) as f64 / span * W };
            let y = H - (value(s) / max).clamp(0.0, 1.0) * (H - 2.0) - 1.0;
            format!("{x:.1},{y:.1}")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn spark(samples: &[MetricSample], value: fn(&MetricSample) -> f64, max: f64, class: &'static str) -> impl IntoView {
    let pts = points(samples, value, max);
    let latest = samples.last().map(value).unwrap_or(0.0);
    let level = if latest / max >= 0.9 { "bad" } else if latest / max >= 0.75 { "warn" } else { "ok" };
    view! {
        <svg class=format!("spark {class} {level}") viewBox=format!("0 0 {W} {H}") preserveAspectRatio="none">
            <polyline points=pts fill="none" stroke-width="1.5" vector-effect="non-scaling-stroke" />
        </svg>
    }
}

fn uptime(s: i64) -> String {
    match s {
        s if s >= 86_400 => format!("{}d {}h", s / 86_400, s % 86_400 / 3600),
        s if s >= 3600 => format!("{}h {}m", s / 3600, s % 3600 / 60),
        s => format!("{}m", s / 60),
    }
}

#[component]
pub fn TelemetryCard() -> impl IntoView {
    let hours = RwSignal::new(24u32);
    let data = RwSignal::new(Vec::<HostMetrics>::new());
    let load = move || {
        let h = hours.get_untracked();
        spawn_local(async move {
            if let Ok(d) = api::metrics(h).await {
                data.set(d);
            }
        })
    };
    load();
    let timer = set_interval_with_handle(
        load,
        std::time::Duration::from_secs(60),
    )
    .ok();
    on_cleanup(move || {
        if let Some(t) = timer {
            t.clear();
        }
    });
    let pick = move |h: u32| {
        hours.set(h);
        load();
    };

    let sort_col = RwSignal::new("host");
    let sort_asc = RwSignal::new(true);
    let os_filter = RwSignal::new(None::<String>);

    let click_sort = move |col: &'static str| {
        if sort_col.get_untracked() == col {
            sort_asc.update(|a| *a = !*a);
        } else {
            sort_col.set(col);
            sort_asc.set(true);
        }
    };

    let os_options = move || {
        let mut names: Vec<String> = data.with(|d| {
            let mut v: Vec<String> = d.iter().filter_map(|h| h.os_name.clone()).collect();
            v.sort();
            v.dedup();
            v
        });
        names.sort();
        names.dedup();
        names
    };

    let rows = move || {
        let mut list = data.get();
        if let Some(f) = os_filter.get() {
            list.retain(|h| h.os_name.as_deref() == Some(f.as_str()));
        }
        let col = sort_col.get();
        let asc = sort_asc.get();
        let last = |h: &HostMetrics| h.samples.last().cloned().unwrap_or(MetricSample { at: 0, load1: 0.0, cpus: 1, mem_used_pct: 0.0, disk_used_pct: 0.0, uptime_s: 0 });
        let per_cpu = |s: &MetricSample| s.load1 / s.cpus.max(1) as f64;
        list.sort_by(|a, b| {
            let (sa, sb) = (last(a), last(b));
            let ord = match col {
                "host" => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                "os" => a.os_name.clone().unwrap_or_default().to_lowercase().cmp(&b.os_name.clone().unwrap_or_default().to_lowercase()),
                "uptime" => sa.uptime_s.cmp(&sb.uptime_s),
                "load" => per_cpu(&sa).partial_cmp(&per_cpu(&sb)).unwrap_or(std::cmp::Ordering::Equal),
                "mem" => sa.mem_used_pct.partial_cmp(&sb.mem_used_pct).unwrap_or(std::cmp::Ordering::Equal),
                "disk" => sa.disk_used_pct.partial_cmp(&sb.disk_used_pct).unwrap_or(std::cmp::Ordering::Equal),
                _ => std::cmp::Ordering::Equal,
            };
            if asc { ord } else { ord.reverse() }
        });
        list
    };

    let arrow = move |col: &'static str| {
        if sort_col.get() == col {
            if sort_asc.get() { " \u{25b2}" } else { " \u{25bc}" }
        } else {
            " \u{21c5}"
        }
    };

    view! {
        <section class="card">
            <div class="toolbar">
                <h2>"Host telemetry"</h2>
                <span class="spacer"></span>
                <select class="osfilter" title="Filter by OS" on:change=move |ev| {
                    let v = event_target_value(&ev);
                    os_filter.set(if v.is_empty() { None } else { Some(v) });
                }>
                    <option value="">"OS: all systems"</option>
                    <For each=os_options key=|o| o.clone() let:o>
                        <option value=o.clone()>{o.clone()}</option>
                    </For>
                </select>
                <button class=move || if hours.get() == 24 { "btn small primary" } else { "btn small" } on:click=move |_| pick(24)>"24 hours"</button>
                <button class=move || if hours.get() == 168 { "btn small primary" } else { "btn small" } on:click=move |_| pick(168)>"7 days"</button>
            </div>
            <Show when=move || data.with(|d| !d.is_empty())
                fallback=|| view! { <p class="muted">"No telemetry yet. It is collected with each patch scan of a trusted host."</p> }>
                <table class="table telemetry">
                    <thead><tr>
                        <th><button class="thsort" title="Click to sort" on:click=move |_| click_sort("host")>"Host"{move || arrow("host")}</button></th>
                        <th><button class="thsort" title="Click to sort" on:click=move |_| click_sort("os")>"OS"{move || arrow("os")}</button></th>
                        <th><button class="thsort" title="Click to sort" on:click=move |_| click_sort("uptime")>"Uptime"{move || arrow("uptime")}</button></th>
                        <th><button class="thsort" title="Click to sort" on:click=move |_| click_sort("load")>"Load per CPU"{move || arrow("load")}</button></th>
                        <th><button class="thsort" title="Click to sort" on:click=move |_| click_sort("mem")>"Memory"{move || arrow("mem")}</button></th>
                        <th><button class="thsort" title="Click to sort" on:click=move |_| click_sort("disk")>"Root disk"{move || arrow("disk")}</button></th>
                    </tr></thead>
                    <tbody>
                        <For each=rows key=|h| (h.host_id, h.samples.len(), h.samples.last().map(|s| s.at)) let:h>
                            {
                                let last = h.samples.last().cloned().unwrap();
                                let per_cpu = |s: &MetricSample| s.load1 / s.cpus.max(1) as f64;
                                view! {
                                    <tr>
                                        <td>{h.name.clone()}</td>
                                        <td class="muted" title=h.kernel.clone().unwrap_or_default()>{h.os_name.clone().unwrap_or_default()}</td>
                                        <td class="mono">{uptime(last.uptime_s)}</td>
                                        <td><div class="metric">{spark(&h.samples, per_cpu, 1.0, "load")}<span class="mono">{format!("{:.2}", per_cpu(&last))}</span></div></td>
                                        <td><div class="metric">{spark(&h.samples, |s| s.mem_used_pct, 100.0, "mem")}<span class="mono">{format!("{:.0}%", last.mem_used_pct)}</span></div></td>
                                        <td><div class="metric">{spark(&h.samples, |s| s.disk_used_pct, 100.0, "disk")}<span class="mono">{format!("{:.0}%", last.disk_used_pct)}</span></div></td>
                                    </tr>
                                }
                            }
                        </For>
                    </tbody>
                </table>
            </Show>
        </section>
    }
}
