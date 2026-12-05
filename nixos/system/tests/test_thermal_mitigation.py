"""Exercise the sysfs mutation contract without accessing real hardware."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

MODULE = Path(__file__).resolve().parents[1] / "modules/thermal-mitigation.py"
spec = importlib.util.spec_from_file_location("thermal_mitigation", MODULE)
thermal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(thermal)


class ThermalMitigationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.state = self.root / "original.json"
        self.put("sys/class/dmi/id/board_name", thermal.BOARD)
        self.put("proc/cpuinfo", "model name : " + thermal.CPU)
        self.policy = "sys/devices/system/cpu/cpufreq/policy0/"
        for name, value in {
            "scaling_driver": "amd-pstate-epp",
            "scaling_max_freq": "4981510",
            "scaling_min_freq": "1740528",
            "energy_performance_preference": "balance_performance",
            "energy_performance_available_preferences": "performance balance_performance balance_power power",
        }.items():
            self.put(self.policy + name, value)
        self.fan = "sys/class/hwmon/hwmon4/"
        self.put(self.fan + "name", "nct6798")
        self.put(self.fan + "temp1_label", "SYSTIN")
        self.put(self.fan + "temp8_label", "PECI Agent 0 Calibration")
        for channel in thermal.FAN_CURVES:
            prefix = self.fan + f"pwm{channel}_"
            self.put(prefix + "enable", "5")
            self.put(prefix + "mode", "1")
            self.put(prefix + "temp_sel", "8" if channel == 2 else "1")
            self.put(prefix + "step_down_time", "800")
            temperatures = ((55000, 70000, 80000, 100000, 125000)
                            if channel == 2 else (40000, 45000, 55000, 100000, 125000))
            duty = (127, 229, 255, 255, 255) if channel == 2 else (102, 153, 255, 255, 255)
            for i, temperature in enumerate(temperatures, 1):
                self.put(prefix + f"auto_point{i}_temp", str(temperature))
            for i, pwm in enumerate(duty, 1):
                self.put(prefix + f"auto_point{i}_pwm", str(pwm))
        self.put(self.fan + "pwm2_weight_temp_sel", "0")

    def snapshot(self):
        return {n: thermal.fan_snapshot(self.root / self.fan, n)
                for n in thermal.FAN_CURVES}

    def assert_target(self):
        for n, actual in self.snapshot().items():
            self.assertEqual(actual, thermal.fan_target(n, actual))
            self.assertEqual(actual["enable"], "5")
            self.assertEqual(actual["mode"], "1")
            self.assertEqual(actual["temp_sel"], "8")
            self.assertEqual(actual["step_down_time"], "4000")

    def put(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value + "\n")

    def value(self, name):
        return (self.root / name).read_text().strip()

    def test_apply_restore(self):
        before = self.snapshot()
        thermal.apply(self.root, self.state)
        self.assertEqual(self.value(self.policy + "scaling_max_freq"), "4981510")
        self.assertEqual(self.value(self.policy + "energy_performance_preference"), "balance_power")
        self.assert_target()
        self.assertEqual(self.value(self.fan + "pwm2_auto_point3_pwm"), "179")
        self.assertEqual(self.value(self.fan + "pwm1_auto_point2_temp"), "66000")
        self.assertEqual(self.value(self.fan + "pwm1_auto_point2_pwm"), "115")
        self.assertEqual(self.value(self.fan + "pwm1_auto_point3_temp"), "70000")
        self.assertEqual(self.value(self.fan + "pwm1_auto_point3_pwm"), "153")
        thermal.restore(self.root, self.state)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.value(self.policy + "scaling_max_freq"), "4981510")
        self.assertEqual(self.value(self.policy + "energy_performance_preference"), "balance_performance")
        self.assertFalse(self.state.exists())

    def test_wrong_hardware_no_write(self):
        before = self.snapshot()
        self.put("sys/class/dmi/id/board_name", "other")
        thermal.apply(self.root, self.state)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.value(self.policy + "scaling_max_freq"), "4981510")

    def test_preserve_stricter_cap_higher_fan_and_explicit_profile(self):
        self.put(self.policy + "scaling_max_freq", "3800000")
        self.put(self.policy + "energy_performance_preference", "power")
        self.put(self.fan + "pwm2_auto_point2_pwm", "250")
        before = self.snapshot()
        thermal.apply(self.root, self.state)
        self.assertEqual(self.value(self.policy + "scaling_max_freq"), "3800000")
        self.assertEqual(self.value(self.policy + "energy_performance_preference"), "power")
        self.assertEqual(self.snapshot()[2], before[2])

    def test_changed_firmware_layout_preserved(self):
        self.put(self.fan + "pwm2_temp_sel", "1")
        before = self.snapshot()
        thermal.apply(self.root, self.state)
        self.assertEqual(self.snapshot()[2], before[2])
        self.assertEqual(self.value(self.fan + "pwm3_temp_sel"), "8")

    def test_unknown_temperature_source_preserved(self):
        self.put(self.fan + "temp8_label", "unknown")
        before = self.snapshot()
        thermal.apply(self.root, self.state)
        self.assertEqual(self.snapshot(), before)

    def test_restore_preserves_later_operator_change(self):
        thermal.apply(self.root, self.state)
        self.put(self.policy + "energy_performance_preference", "performance")
        self.put(self.fan + "pwm2_enable", "1")
        modified = self.snapshot()[2]
        thermal.restore(self.root, self.state)
        self.assertEqual(self.value(self.policy + "energy_performance_preference"), "performance")
        self.assertEqual(self.snapshot()[2], modified)

    def test_intervening_fan_point_change_preserves_whole_curve(self):
        thermal.apply(self.root, self.state)
        # Even a point not owned by the apply invalidates restoration of the group.
        self.put(self.fan + "pwm2_auto_point5_temp", "124000")
        modified = self.snapshot()[2]
        thermal.restore(self.root, self.state)
        self.assertEqual(self.snapshot()[2], modified)

    def test_partial_write_failure_restores_original_values(self):
        before = self.snapshot()
        original_write = thermal.write
        def fail_once(path, value):
            if path.name == "pwm2_auto_point3_pwm" and value == "179":
                raise OSError("simulated write failure")
            return original_write(path, value)
        with patch.object(thermal, "write", side_effect=fail_once):
            with self.assertRaises(OSError):
                thermal.apply(self.root, self.state)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.value(self.policy + "scaling_max_freq"), "4981510")
        self.assertEqual(self.value(self.policy + "energy_performance_preference"), "balance_performance")
        self.assertFalse(self.state.exists())

    def test_failed_write_that_took_effect_is_rolled_back(self):
        before = self.snapshot()
        original_write = thermal.write
        def fail_after(path, value):
            original_write(path, value)
            if path.name == "pwm1_temp_sel" and value == "8":
                raise OSError("simulated failed readback after write")
        with patch.object(thermal, "write", side_effect=fail_after):
            with self.assertRaises(OSError):
                thermal.apply(self.root, self.state)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.state.exists())

    def test_known_prior_mitigation_and_85_degree_firmware(self):
        self.put(self.fan + "pwm2_auto_point1_pwm", "128")
        self.put(self.fan + "pwm2_auto_point2_pwm", "230")
        self.put(self.fan + "pwm2_auto_point3_temp", "85000")
        self.put(self.fan + "pwm1_auto_point1_pwm", "153")
        before = self.snapshot()
        thermal.apply(self.root, self.state)
        self.assert_target()
        thermal.restore(self.root, self.state)
        self.assertEqual(self.snapshot(), before)

    def test_boot_stop_and_reboot_reapply(self):
        before = self.snapshot()
        for _ in range(2):
            thermal.apply(self.root, self.state)
            self.assert_target()
            thermal.restore(self.root, self.state)
            self.assertEqual(self.snapshot(), before)
            self.assertFalse(self.state.exists())

    def test_already_live_target_not_owned_or_overwritten(self):
        for n, before in self.snapshot().items():
            for key, value in thermal.fan_target(n, before).items():
                self.put(self.fan + f"pwm{n}_" + key, value)
        before = self.snapshot()
        thermal.apply(self.root, self.state)
        self.assertFalse(any("fan_group" in c for c in json.loads(self.state.read_text())))
        thermal.restore(self.root, self.state)
        self.assertEqual(self.snapshot(), before)

    def test_upgrade_exact_previous_managed_curves(self):
        previous = {
            1: ((37000, 47000, 66000, 73000, 125000), (102, 128, 153, 255, 255)),
            2: ((37000, 47000, 66000, 72000, 125000), (127, 153, 179, 255, 255)),
            3: ((37000, 66000, 70000, 73000, 125000), (102, 115, 153, 255, 255)),
            4: ((37000, 47000, 66000, 73000, 125000), (102, 102, 115, 255, 255)),
        }
        for n, before in self.snapshot().items():
            for key, value in thermal.fan_target(n, before).items():
                self.put(self.fan + f"pwm{n}_" + key, value)
            for i, (temp, pwm) in enumerate(zip(*previous[n]), 1):
                self.put(self.fan + f"pwm{n}_auto_point{i}_temp", str(temp))
                self.put(self.fan + f"pwm{n}_auto_point{i}_pwm", str(pwm))
        self.put(self.fan + "pwm4_auto_point3_pwm", "160")
        before = self.snapshot()
        thermal.apply(self.root, self.state)
        after = self.snapshot()
        for n in (1, 2, 3):
            self.assertEqual(after[n], thermal.fan_target(n, before[n]))
            self.assertEqual(after[n]["auto_point4_pwm"], "217")
            self.assertEqual(after[n]["auto_point5_pwm"], "255")
            self.assertEqual(after[n]["auto_point5_temp"], "72000" if n == 2 else "73000")
        self.assertEqual(after[4], before[4])
        thermal.restore(self.root, self.state)
        self.assertEqual(self.snapshot(), before)

    def test_every_intermediate_curve_is_monotone(self):
        original_write = thermal.write
        def observe(path, value):
            original_write(path, value)
            for snap in self.snapshot().values():
                for kind in ("temp", "pwm"):
                    points = [int(snap[f"auto_point{i}_{kind}"]) for i in range(1, 6)]
                    self.assertEqual(points, sorted(points))
                self.assertEqual(snap["enable"], "5")
                self.assertEqual(snap["mode"], "1")
                self.assertEqual(snap["auto_point5_pwm"], "255")
        with patch.object(thermal, "write", side_effect=observe):
            thermal.apply(self.root, self.state)
            thermal.restore(self.root, self.state)

    def test_legacy_fan_state_restores_owned_points(self):
        self.put(self.fan + "pwm2_auto_point3_temp", "85000")
        self.put(self.fan + "pwm2_auto_point2_pwm", "230")
        key = self.fan + "pwm2_auto_point2_pwm"
        self.state.write_text(json.dumps([{"path": key, "old": "229", "new": "230"}]))
        thermal.restore(self.root, self.state)
        self.assertEqual(self.value(key), "229")

    def test_apply_never_reads_or_writes_frequency_limits(self):
        original_read = thermal.read
        original_write = thermal.write

        def guarded_read(path):
            if path.name in ("scaling_max_freq", "scaling_min_freq"):
                self.fail("apply must not read frequency limits")
            return original_read(path)

        def guarded_write(path, value):
            if path.name in ("scaling_max_freq", "scaling_min_freq"):
                self.fail("apply must not write frequency limits")
            return original_write(path, value)

        with patch.object(thermal, "read", side_effect=guarded_read):
            with patch.object(thermal, "write", side_effect=guarded_write):
                thermal.apply(self.root, self.state)
                thermal.restore(self.root, self.state)
        self.assertEqual(self.value(self.policy + "scaling_max_freq"), "4981510")

    def test_legacy_frequency_state_restored_only_if_still_owned(self):
        key = self.policy + "scaling_max_freq"
        for current, expected in (("4200000", "4981510"), ("3800000", "3800000")):
            with self.subTest(current=current):
                self.put(key, current)
                self.state.write_text(json.dumps([{"path": key, "old": "4981510",
                                                   "new": "4200000"}]))
                thermal.restore(self.root, self.state)
                self.assertEqual(self.value(key), expected)
                self.assertFalse(self.state.exists())

    def test_rollback_does_not_restore_unattempted_external_target(self):
        original_write = thermal.write
        before = self.snapshot()
        def intervene(path, value):
            original_write(path, value)
            if path.name == "energy_performance_preference" and value == "balance_power":
                self.put(self.fan + "pwm1_temp_sel", "8")
        with patch.object(thermal, "write", side_effect=intervene):
            with self.assertRaisesRegex(RuntimeError, "concurrent fan curve change"):
                thermal.apply(self.root, self.state)
        self.assertEqual(self.value(self.policy + "scaling_max_freq"), "4981510")
        self.assertEqual(self.value(self.policy + "energy_performance_preference"), "balance_performance")
        before[1]["temp_sel"] = "8"
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.state.exists())

    def test_cpu_frequency_readback_can_converge_after_write(self):
        path = self.root / (self.policy + "scaling_max_freq")
        with patch.object(thermal, "read", side_effect=["4981510", "4200000"]):
            thermal.write(path, "4200000")
        self.assertEqual(path.read_text().strip(), "4200000")

    def test_cpu_frequency_readback_timeout_is_not_success(self):
        path = self.root / (self.policy + "scaling_max_freq")
        with patch.object(thermal, "read", return_value="4981510"):
            with self.assertRaisesRegex(RuntimeError, "readback failed"):
                thermal.write(path, "4200000")

    def test_fan_readback_mismatch_is_not_retried(self):
        path = self.root / (self.fan + "pwm2_auto_point1_pwm")
        with patch.object(thermal, "read", return_value="51") as observed:
            with self.assertRaisesRegex(RuntimeError, "readback failed"):
                thermal.write(path, "128")
        self.assertEqual(observed.call_count, 1)

    def test_missing_fan_device_keeps_cpu_energy_preference(self):
        (self.root / self.fan / "name").unlink()
        thermal.apply(self.root, self.state)
        self.assertEqual(self.value(self.policy + "scaling_max_freq"), "4981510")
        self.assertEqual(self.value(self.policy + "energy_performance_preference"), "balance_power")


if __name__ == "__main__":
    unittest.main()
