# Copyright Red Hat, Inc.
# SPDX-License-Identifier: GPL-2.0-or-later
"""Test default-off CAA migration without an installed PKI service.

The shipped upgrade script and configuration template operate on real temporary
files. Migration cases stub the upgrade framework; the selection test loads the
actual planner and version handling. Cases cover preservation of
administrator policy, links, repeat execution and visible migration failures;
installed upgrade-command behavior belongs to check_installed_upgrade.py.
"""

import importlib.util
from pathlib import Path
import shutil
import tempfile
import types
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / 'base/server/upgrade/12.0.0/02-AddACMECAAConfig.py'
TEMPLATE = ROOT / 'base/acme/conf/caa.conf'


class ACMECAAUpgradeTest(unittest.TestCase):

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='caa-upgrade-')
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.template = self.root / 'share/acme/conf/caa.conf'
        self.template.parent.mkdir(parents=True)
        shutil.copyfile(TEMPLATE, self.template)
        self.destination = self.root / 'instance/acme/caa.conf'
        self.destination.parent.mkdir(parents=True)

        # Only the framework boundary is stubbed. Exercise the shipped migration
        # and template against real files without requiring installed PKI modules.
        pki = types.ModuleType('pki')
        pki.server = types.ModuleType('pki.server')
        pki.server.PKIServer = types.SimpleNamespace(SHARE_DIR=str(self.root / 'share'))
        pki.server.upgrade = types.ModuleType('pki.server.upgrade')
        pki.server.upgrade.PKIServerUpgradeScriptlet = type('Scriptlet', (), {})
        spec = importlib.util.spec_from_file_location('add_acme_caa_config', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        with patch.dict('sys.modules', {'pki': pki, 'pki.server': pki.server,
                                       'pki.server.upgrade': pki.server.upgrade}):
            spec.loader.exec_module(module)
        self.migration = module.AddACMECAAConfig()
        self.migration.backup = Mock()
        self.instance = types.SimpleNamespace(copyfile=Mock(side_effect=shutil.copyfile))
        self.subsystem = types.SimpleNamespace(name='acme', caa_conf=str(self.destination))

    def upgrade(self):
        self.migration.upgrade_subsystem(self.instance, self.subsystem)

    def test_missing_configuration_uses_default_off_template_and_instance_copy(self):
        self.upgrade()
        self.assertEqual(self.template.read_bytes(), self.destination.read_bytes())
        settings = dict(line.split('=', 1) for line in self.destination.read_text().splitlines()
                        if line and not line.startswith('#'))
        self.assertEqual({'enabled': 'false'}, settings)
        self.migration.backup.assert_called_once_with(str(self.destination))
        # The real instance helper supplies standard ownership and permissions.
        self.instance.copyfile.assert_called_once_with(str(self.template), str(self.destination))

    def test_existing_enabled_or_disabled_policy_is_preserved(self):
        """
        Run the same migration against both administrator choices without replacing content or
        permissions.
        """
        for enabled in ('true', 'false'):
            with self.subTest(enabled=enabled):
                content = f'# Administrator policy\nenabled={enabled}\nissuerIdentifiers=ca.example.com\n'
                self.destination.write_text(content)
                self.destination.chmod(0o600)
                self.upgrade()
                self.assertEqual(content, self.destination.read_text())
                self.assertEqual(0o600, self.destination.stat().st_mode & 0o777)
        self.migration.backup.assert_not_called()
        self.instance.copyfile.assert_not_called()

    def test_repeated_upgrade_does_not_replace_newly_configured_policy(self):
        self.upgrade()
        self.destination.write_text('enabled=true\n# Configured after migration\n')
        self.upgrade()
        self.assertEqual('enabled=true\n# Configured after migration\n', self.destination.read_text())
        self.assertEqual(1, self.instance.copyfile.call_count)

    def test_non_acme_subsystems_do_not_require_acme_attributes_or_template(self):
        self.template.unlink()
        for name in ('ca', 'kra', 'ocsp', 'est'):
            self.migration.upgrade_subsystem(self.instance, types.SimpleNamespace(name=name))
        self.instance.copyfile.assert_not_called()
        self.migration.backup.assert_not_called()

    def test_existing_symlink_is_not_replaced(self):
        target = self.root / 'administrator.conf'
        target.write_text('enabled=true\n')
        self.destination.symlink_to(target)
        self.upgrade()
        self.assertTrue(self.destination.is_symlink())
        self.assertEqual('enabled=true\n', target.read_text())
        self.instance.copyfile.assert_not_called()

    def test_dangling_symlink_is_not_followed_or_replaced(self):
        self.destination.symlink_to(self.root / 'missing-administrator.conf')
        self.upgrade()
        self.assertTrue(self.destination.is_symlink())
        self.instance.copyfile.assert_not_called()

    def test_missing_template_failure_is_not_hidden(self):
        self.template.unlink()
        with self.assertRaises(FileNotFoundError):
            self.upgrade()
        self.assertFalse(self.destination.exists())

    def test_backup_failure_prevents_writing_configuration(self):
        self.migration.backup.side_effect = OSError('Backup unavailable')
        with self.assertRaises(OSError):
            self.upgrade()
        self.instance.copyfile.assert_not_called()


class ACMECAAUpgradePlanTest(unittest.TestCase):

    def test_existing_versions_select_the_caa_migration(self):
        """Exercise the real planner without importing installed PKI services."""
        pki = types.ModuleType('pki')
        pki.SHARE_DIR = '/usr/share/pki'
        pki.LOG_DIR = '/var/log/pki'
        pki.CONF_DIR = '/etc/pki'
        with patch.dict('sys.modules', {'pki': pki}) as modules:
            # Load the actual version and planning code, stubbing only package
            # initialization, which normally imports unrelated service libraries.
            for name in ('util', 'upgrade'):
                spec = importlib.util.spec_from_file_location(
                    'pki.' + name, ROOT / 'base/common/python/pki' / (name + '.py'))
                module = importlib.util.module_from_spec(spec)
                setattr(pki, name, module)
                modules['pki.' + name] = module
                spec.loader.exec_module(module)

            planner = pki.upgrade.PKIUpgrader(str(ROOT / 'base/server/upgrade'))
            for current in ('11.10.0', '11.10.1', '12.0.0'):
                with self.subTest(current=current):
                    with patch.object(planner, 'get_current_version',
                                      return_value=pki.util.Version(current)), \
                            patch.object(planner, 'get_target_version',
                                         return_value=pki.util.Version('12.0.0')):
                        selected = [Path(planner.version_dir(version)) / SCRIPT.name
                                    for version in planner.versions()]
                    self.assertIn(SCRIPT, selected)
                    self.assertTrue(SCRIPT.is_file())


if __name__ == '__main__':
    unittest.main()
