from pathlib import Path

BASE = Path(__file__).resolve().parents[1] / 'phase2' / 'linux'


def test_startup_orders_firewall_before_sandbox_and_healthchecks():
    s = (BASE / 'scs-phase2-start.sh').read_text(encoding='utf-8')
    assert 'docker_compose up --no-start --no-build sandbox sandbox_proxy management' in s
    assert 'scs-phase2-firewall.sh' in s
    assert s.index('scs-phase2-firewall.sh') < s.index('up -d --no-build --no-recreate sandbox')
    assert s.index('up -d --no-build --no-recreate sandbox') < s.index('wait_healthy "$SCS_SANDBOX_CONTAINER"')
    assert s.index('wait_healthy "$SCS_SANDBOX_CONTAINER"') < s.index('up -d --no-build --no-recreate sandbox_proxy')
    assert s.index('up -d --no-build --no-recreate management') < s.index('wait_healthy "$SCS_MANAGEMENT_CONTAINER"')


def test_firewall_is_scoped_and_idempotent():
    s = (BASE / 'scs-phase2-firewall.sh').read_text(encoding='utf-8')
    assert 'nft delete table inet "$SCS_NFT_TABLE"' in s
    assert 'table inet $SCS_NFT_TABLE' in s
    assert 'flush ruleset' not in s.lower()
    assert 'docker0' not in s
    assert 'iifname "$bridge" oifname != "$bridge" counter drop' in s


def test_watchdog_has_lock_retries_and_bounded_recovery():
    s = (BASE / 'scs-phase2-watchdog.sh').read_text(encoding='utf-8')
    assert 'flock -n 9' in s
    assert 'MAX_RETRIES=' in s
    assert 'BACKOFF_SECONDS=' in s
    assert 'docker_compose up -d --no-build --no-recreate "$svc"' in s
    assert 'SCS_WATCHDOG_MAX_RETRIES' in s


def test_systemd_units_reference_protected_linux_paths():
    units = ['scs-phase2-startup.service','scs-phase2-watchdog.service','scs-phase2-r2-sync.service','scs-phase2-tracee-monitor.service']
    for name in units:
        s = (BASE / 'systemd' / name).read_text(encoding='utf-8')
        assert '/usr/local/lib/scs-phase2/' in s
        assert '/mnt/c/' not in s


def test_timers_have_expected_intervals():
    r2 = (BASE / 'systemd' / 'scs-phase2-r2-sync.timer').read_text(encoding='utf-8')
    tr = (BASE / 'systemd' / 'scs-phase2-tracee-monitor.timer').read_text(encoding='utf-8')
    wd = (BASE / 'systemd' / 'scs-phase2-watchdog.timer').read_text(encoding='utf-8')
    assert 'OnUnitActiveSec=600sec' in r2
    assert 'OnUnitActiveSec=30sec' in tr
    assert 'OnUnitActiveSec=60sec' in wd


def test_windows_launcher_uses_protected_copy_not_repo_script():
    s = (Path(__file__).resolve().parents[1] / 'phase2' / 'windows' / 'Start-SCSPhase2.ps1').read_text(encoding='utf-8')
    assert '/usr/local/lib/scs-phase2/scs-phase2-start.sh' in s
    assert '/mnt/c/' not in s
    assert 'Ubuntu-24.04' in s
