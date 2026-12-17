use baric_core::{
    EvidenceReport, FitStatus, SelfHostedCatalog, evaluate_app_fit, evaluate_combo_stack,
    evaluate_full_catalog,
};
use std::fs;
use std::path::PathBuf;

fn load_fixture(name: &str) -> EvidenceReport {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("fixtures")
        .join(name);
    let raw = fs::read_to_string(&path).unwrap_or_else(|e| panic!("missing fixture {path:?}: {e}"));
    let mut r: EvidenceReport = serde_json::from_str(&raw).unwrap();
    r.recompute_findings();
    r
}

fn verdict_for(report: &EvidenceReport, cat: &SelfHostedCatalog, slug: &str) -> FitStatus {
    let app = cat
        .find_app(slug)
        .unwrap_or_else(|| panic!("missing slug {slug}"));
    evaluate_app_fit(report, app, cat.archetypes.get(&app.archetype)).status
}

#[test]
fn calibrates_let_1c1g_budget_kvm_accurately() {
    let cat = SelfHostedCatalog::embedded().unwrap();
    let host = load_fixture("let-1c1g-budget-kvm.json");

    // Lightweight staples thrive on 1C/1G
    assert_eq!(verdict_for(&host, &cat, "caddy"), FitStatus::Ready);
    assert_eq!(verdict_for(&host, &cat, "vaultwarden"), FitStatus::Ready);
    assert_eq!(verdict_for(&host, &cat, "wireguard"), FitStatus::Ready);
    assert_eq!(verdict_for(&host, &cat, "forgejo"), FitStatus::Ready);
    assert_eq!(verdict_for(&host, &cat, "miniflux"), FitStatus::Ready);
    assert_eq!(verdict_for(&host, &cat, "navidrome"), FitStatus::Ready);

    // Heavy suites are firmly blocked on 1C/1G without swap
    assert_eq!(
        verdict_for(&host, &cat, "immich-full-ml"),
        FitStatus::Incompatible
    );
    assert_eq!(
        verdict_for(&host, &cat, "gitlab-ce"),
        FitStatus::Incompatible
    );
    assert_eq!(
        verdict_for(&host, &cat, "authentik"),
        FitStatus::Incompatible
    );

    // Realistic 1G starter combo stack succeeds cleanly
    let starter = evaluate_combo_stack(
        &host,
        &[
            "caddy",
            "vaultwarden",
            "wireguard",
            "freshrss",
            "beszel-hub",
        ],
        &cat,
    )
    .unwrap();
    assert!(matches!(
        starter.overall_status,
        FitStatus::Ready | FitStatus::Conditional
    ));
}

#[test]
fn catches_oversold_2c4g_noisy_neighbor_and_slow_fsync() {
    let cat = SelfHostedCatalog::embedded().unwrap();
    let host = load_fixture("oversold-2c4g-noisy-kvm.json");

    assert!(
        host.findings
            .iter()
            .any(|f| f.rule_id == "ATTR-HYPERVISOR-CPU-STEAL")
    );
    assert!(
        host.findings
            .iter()
            .any(|f| f.rule_id == "ATTR-STORAGE-FSYNC-TAIL")
    );

    // Even though 4 GiB RAM exceeds Postgres/Immich-Lite idle needs, 29.5% steal + 74ms fsync bottlenecks them
    assert_eq!(
        verdict_for(&host, &cat, "postgresql"),
        FitStatus::Bottlenecked
    );
    assert_eq!(
        verdict_for(&host, &cat, "immich-lite-external-ml"),
        FitStatus::Bottlenecked
    );
    assert_eq!(
        verdict_for(&host, &cat, "coding-agent-devbox"),
        FitStatus::Bottlenecked
    );
}

#[test]
fn validates_lab_4c8g_devbox_and_separates_audio_vs_video_jellyfin() {
    let cat = SelfHostedCatalog::embedded().unwrap();
    let host = load_fixture("lab-4c8g-agent-devbox.json");

    assert_eq!(
        verdict_for(&host, &cat, "coding-agent-devbox"),
        FitStatus::Ready
    );
    assert_eq!(verdict_for(&host, &cat, "immich-full-ml"), FitStatus::Ready);
    assert_eq!(verdict_for(&host, &cat, "postgresql"), FitStatus::Ready);
    assert_eq!(verdict_for(&host, &cat, "paperless-ngx"), FitStatus::Ready);

    // Direct Play + Audio AAC transcode is READY, whereas 1080p SW video transcode without GPU is BOTTLENECKED
    assert_eq!(
        verdict_for(&host, &cat, "jellyfin-direct-audio"),
        FitStatus::Ready
    );
    assert_eq!(
        verdict_for(&host, &cat, "jellyfin-1080p-transcode"),
        FitStatus::Bottlenecked
    );

    // Passive report without benchmarks must mark jellyfin-1080p-transcode Conditional (never READY)
    let mut passive_host = host.clone();
    passive_host.benchmarks = None;
    assert_eq!(
        verdict_for(&passive_host, &cat, "jellyfin-1080p-transcode"),
        FitStatus::Conditional
    );

    let full_stack = evaluate_combo_stack(
        &host,
        &[
            "caddy",
            "vaultwarden",
            "immich-lite-external-ml",
            "postgresql",
            "paperless-ngx",
            "freshrss",
        ],
        &cat,
    )
    .unwrap();
    assert_eq!(full_stack.overall_status, FitStatus::Ready);
}

#[test]
fn lxc_qsv_and_dedicated_thermal_fixtures_calibrate_expected_boundaries() {
    let cat = SelfHostedCatalog::embedded().unwrap();

    // LXC container surfaces container caveats & masked PSI disclosure
    let lxc = load_fixture("lxc-masked-2c2g.json");
    assert!(
        lxc.findings
            .iter()
            .any(|f| f.rule_id == "ATTR-OBSERVABILITY-MASKED")
    );
    assert_eq!(verdict_for(&lxc, &cat, "wireguard"), FitStatus::Conditional);

    // Intel QSV VDS unlocks 1080p/4K hardware video transcoding & Frigate NVR
    let qsv = load_fixture("media-4c16g-intel-qsv.json");
    assert_eq!(
        verdict_for(&qsv, &cat, "jellyfin-1080p-transcode"),
        FitStatus::Ready
    );
    assert_eq!(
        verdict_for(&qsv, &cat, "plex-media-server"),
        FitStatus::Ready
    );
    assert_eq!(verdict_for(&qsv, &cat, "frigate-nvr"), FitStatus::Ready);

    // Thermal-throttled 32G dedicated box triggers dedicated clock/thermal finding & retention bottleneck
    let dedi = load_fixture("dedicated-8c32g-thermal-throttle.json");
    assert!(
        dedi.findings
            .iter()
            .any(|f| f.rule_id == "ATTR-DEDICATED-FREQ-THERMAL")
    );
    let all = evaluate_full_catalog(&dedi, &cat);
    assert_eq!(all.len(), cat.apps.len());
}
