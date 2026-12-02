import subprocess
from pathlib import Path

DEPLOY = Path(__file__).resolve().parents[1] / "deploy"


def test_scripts_have_valid_syntax():
    for script in sorted(DEPLOY.glob("*.sh")):
        result = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        assert result.returncode == 0, f"{script.name}: {result.stderr}"


def test_service_runs_one_worker_and_old_services_are_removed():
    service = (DEPLOY / "glpi-maj-web.service").read_text(encoding="utf-8")
    assert "--workers 1" in service
    common = (DEPLOY / "commun.sh").read_text(encoding="utf-8")
    for unit in ("glpi-maj-web-verif.timer", "glpi-maj-web-taches.service"):
        assert unit in common
    assert not (DEPLOY / "glpi-maj-web-verif.timer").exists()


def test_update_never_writes_config_or_apache():
    update = (DEPLOY / "update.sh").read_text(encoding="utf-8")
    assert "config.env" not in update.replace("/etc/glpi-maj-web/config.env et la configuration Apache ne sont jamais modifiés", "")
    assert "apache2" not in update
