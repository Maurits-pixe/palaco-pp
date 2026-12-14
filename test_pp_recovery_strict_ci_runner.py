"""Synthetic unit checks for CI's fail-closed test-result policy."""
import copy
from contextlib import redirect_stdout
from io import StringIO
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
from types import ModuleType, FunctionType
from unittest.mock import patch
import unittest

from pp_recovery_strict_ci_runner import (SUITES, loaded_test_ids, loaded_test_objects, run,
    verify_suite_origin, verify_critical_source_integrity, verify_test_source_integrity,
    verify_imported_critical_module_origins, verify_loaded_test_class_bindings,
    snapshot_loaded_test_methods, verify_loaded_test_method_snapshot,
    snapshot_test_method_code, verify_test_method_code_snapshot,
    verify_test_method_execution_parameters,
    verify_test_method_global_namespace,
    snapshot_test_fixture_hooks, verify_test_fixture_hook_snapshot,
    verify_fixture_hook_execution_context,
    verify_module_fixture_hooks_absent,
    verify_suite_loader_hook_absent, verify_loader_hook_not_declared,
    verify_unittest_loader_configuration,
    snapshot_unittest_loader_methods, verify_unittest_loader_method_snapshot,
    verify_loader_instance_method_bindings,
    snapshot_unittest_suite_methods, verify_unittest_suite_method_snapshot,
    verify_suite_instance_method_bindings, verify_nested_suite_instance_bindings,
    snapshot_nested_suite_instances, verify_nested_suite_instance_snapshot,
    snapshot_unittest_case_dispatch, verify_unittest_case_dispatch_snapshot,
    verify_loaded_test_case_dispatch,
    snapshot_tracking_result_callbacks, verify_tracking_result_callback_snapshot,
    verify_tracking_result_instance_bindings,
    snapshot_result_verdict_method, verify_result_verdict_method,
    verify_result_verdict_execution_parameters,
    verify_executed_result_verdict_consistency,
    snapshot_subtest_result_callback, verify_subtest_result_callback,
    verify_executed_subtest_callback_binding,
    verify_factory_probe_subtest_bindings,
    verify_factory_probe_run_lifecycle_bindings,
    verify_factory_probe_verdict_bindings,
    verify_factory_probe_verdict_execution,
    verify_factory_probe_runner_configuration_binding,
    verify_text_test_runner_configuration,
    verify_runner_instance_method_bindings,
    snapshot_runner_result_factory, verify_runner_result_factory_snapshot,
    verify_runner_result_factory_execution_parameters,
    verify_runner_result_factory_output, verify_result_initial_standard_state,
    verify_result_probe_journal_independence,
    verify_executed_result_journal_separation,
    snapshot_base_result_callbacks, verify_base_result_callback_snapshot,
    snapshot_text_result_callbacks, verify_text_result_callback_snapshot,
    verify_text_result_callback_parameters,
    verify_base_result_callback_parameters,
    snapshot_result_run_lifecycle, verify_result_run_lifecycle,
    verify_result_instance_run_lifecycle,
    TrackingTextTestResult)
from pp_recovery_ci_inventory import CRITICAL_MODULES, ROOT

BOUNDARY_METADATA = {
    "schema": "palaco.pp.recovery-002-ci-inventory-observation.v1",
    "reference": "PP-RECOVERY-002",
    "coverageState": "ALL_SCOPED_FILES_PRESENT_NOT_EXECUTION_PROOF",
    "registeredSuites": len(SUITES),
    "criticalModules": len(CRITICAL_MODULES),
    "issuance": "NOT_AUTHORIZED",
    "deployment": "BLOCKED",
}


class StrictRunnerPolicyTests(unittest.TestCase):
    def test_unauthorized_issuance_or_unblocked_deployment_fails_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        for field, invalid in (("issuance", "AUTHORIZED"),
                               ("issuance", None),
                               ("deployment", "READY"),
                               ("deployment", None)):
            with self.subTest(field=field, invalid=invalid):
                inventory = audit_security_inventory(SUITES)
                inventory[field] = invalid
                with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                           return_value=inventory):
                    with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run") as execute:
                        with redirect_stdout(StringIO()) as log:
                            self.assertEqual(1, run())
                        self.assertIn("INVENTORY_AUTHORIZATION_INVALID", log.getvalue())
                        execute.assert_not_called()

    def test_mismatched_provenance_or_coverage_metadata_fails_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        cases = (
            ("schema", "unknown.schema"),
            ("reference", "OTHER-RECOVERY"),
            ("coverageState", "EXECUTION_PROVEN"),
            ("registeredSuites", len(SUITES) - 1),
            ("criticalModules", len(CRITICAL_MODULES) + 1),
        )
        for field, invalid in cases:
            with self.subTest(field=field):
                inventory = audit_security_inventory(SUITES)
                inventory[field] = invalid
                with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                           return_value=inventory):
                    with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run") as execute:
                        with redirect_stdout(StringIO()) as log:
                            self.assertEqual(1, run())
                        self.assertIn("INVENTORY_BOUNDARY_INVALID", log.getvalue())
                        execute.assert_not_called()

    def test_missing_boundary_field_fails_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        for field in ("issuance", "deployment", "schema", "coverageState"):
            with self.subTest(field=field):
                inventory = audit_security_inventory(SUITES)
                del inventory[field]
                with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                           return_value=inventory):
                    with redirect_stdout(StringIO()):
                        self.assertEqual(1, run())

    def test_critical_import_origin_valid_for_real_module(self):
        name = CRITICAL_MODULES[0]
        module = ModuleType(name)
        module.__file__ = str(ROOT / f"{name}.py")
        digests = {
            item: hashlib.sha256((ROOT / f"{item}.py").read_bytes()).hexdigest()
            for item in CRITICAL_MODULES
        }
        with patch.dict("sys.modules", {name: module}):
            self.assertTrue(verify_imported_critical_module_origins(digests))

    def test_shadowed_critical_import_with_same_bytes_is_rejected(self):
        name = CRITICAL_MODULES[0]
        digests = {
            item: hashlib.sha256((ROOT / f"{item}.py").read_bytes()).hexdigest()
            for item in CRITICAL_MODULES
        }
        with TemporaryDirectory() as temporary:
            external = Path(temporary) / f"{name}.py"
            external.write_bytes((ROOT / f"{name}.py").read_bytes())
            counterfeit = ModuleType(name)
            counterfeit.__file__ = str(external)
            with patch.dict("sys.modules", {name: counterfeit}):
                self.assertFalse(
                    verify_imported_critical_module_origins(digests)
                )

    def test_import_origin_absent_or_invalid_hash_map_fails_closed(self):
        name = CRITICAL_MODULES[0]
        digests = {
            item: hashlib.sha256((ROOT / f"{item}.py").read_bytes()).hexdigest()
            for item in CRITICAL_MODULES
        }
        counterfeit = ModuleType(name)
        with patch.dict("sys.modules", {name: counterfeit}):
            self.assertFalse(
                verify_imported_critical_module_origins(digests)
            )
        self.assertFalse(verify_imported_critical_module_origins({}))

    def test_shadowed_critical_import_blocks_runner_execution(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        name = CRITICAL_MODULES[0]
        with TemporaryDirectory() as temporary:
            external = Path(temporary) / f"{name}.py"
            external.write_bytes((ROOT / f"{name}.py").read_bytes())
            counterfeit = ModuleType(name)
            counterfeit.__file__ = str(external)
            with patch.dict("sys.modules", {name: counterfeit}):
                with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                           return_value=inventory):
                    with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run") as execute:
                        with redirect_stdout(StringIO()) as log:
                            self.assertEqual(1, run())
                        self.assertIn("CRITICAL_IMPORT_ORIGIN_MISMATCH", log.getvalue())
                        execute.assert_not_called()

    def test_critical_import_shadowed_during_run_fails_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        name = CRITICAL_MODULES[0]
        with TemporaryDirectory() as temporary:
            external = Path(temporary) / f"{name}.py"
            external.write_bytes((ROOT / f"{name}.py").read_bytes())
            counterfeit = ModuleType(name)
            counterfeit.__file__ = str(external)
            with patch.dict("sys.modules", {}):
                def inject_shadow(_suite):
                    import sys
                    sys.modules[name] = counterfeit
                    return unittest.TestResult()
                with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                           return_value=inventory):
                    with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                               side_effect=inject_shadow) as execute:
                        with redirect_stdout(StringIO()) as log:
                            self.assertEqual(1, run())
                        self.assertIn(
                            "CRITICAL_IMPORT_CHANGED_DURING_RUN",
                            log.getvalue(),
                        )
                        execute.assert_called_once()

    def test_same_origin_import_object_replacement_during_run_fails_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        import sys
        inventory = audit_security_inventory(SUITES)
        name = CRITICAL_MODULES[0]
        original = ModuleType(name)
        original.__file__ = str(ROOT / f"{name}.py")
        substitute = ModuleType(name)
        substitute.__file__ = original.__file__
        # Import real test suites before installing a synthetic module.
        # Otherwise Python's first suite import can fail at discovery
        # instead of exercising the intended post-run gate.
        for suite_name in SUITES:
            __import__(suite_name)
        with patch.dict("sys.modules", {name: original}):
            def replace_module(_suite):
                sys.modules[name] = substitute
                return unittest.TestResult()
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=replace_module) as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn(
                        "CRITICAL_IMPORT_OBJECT_CHANGED_DURING_RUN",
                        log.getvalue(),
                    )
                    execute.assert_called_once()

    def test_critical_import_disappearing_during_run_fails_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        import sys
        inventory = audit_security_inventory(SUITES)
        name = CRITICAL_MODULES[0]
        original = ModuleType(name)
        original.__file__ = str(ROOT / f"{name}.py")
        # Import real test suites before installing a synthetic module.
        # Otherwise Python's first suite import can fail at discovery
        # instead of exercising the intended post-run gate.
        for suite_name in SUITES:
            __import__(suite_name)
        with patch.dict("sys.modules", {name: original}):
            def remove_module(_suite):
                sys.modules.pop(name, None)
                return unittest.TestResult()
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=remove_module):
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn(
                        "CRITICAL_IMPORT_OBJECT_CHANGED_DURING_RUN",
                        log.getvalue(),
                    )

    def test_security_suite_module_replacement_during_run_is_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        import sys
        inventory = audit_security_inventory(SUITES)
        for suite_name in SUITES:
            __import__(suite_name)
        name = SUITES[0]
        original = sys.modules[name]
        substitute = ModuleType(name)
        substitute.__file__ = original.__file__
        with patch.dict("sys.modules", {name: original}):
            def replace_module(_suite):
                sys.modules[name] = substitute
                return unittest.TestResult()
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=replace_module) as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn(
                        "TEST_IMPORT_OBJECT_CHANGED_DURING_RUN",
                        log.getvalue(),
                    )
                    execute.assert_called_once()

    def test_security_suite_module_disappearing_during_run_is_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        import sys
        inventory = audit_security_inventory(SUITES)
        for suite_name in SUITES:
            __import__(suite_name)
        name = SUITES[0]
        original = sys.modules[name]
        with patch.dict("sys.modules", {name: original}):
            def remove_module(_suite):
                sys.modules.pop(name, None)
                return unittest.TestResult()
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=remove_module) as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn(
                        "TEST_IMPORT_OBJECT_CHANGED_DURING_RUN",
                        log.getvalue(),
                    )
                    execute.assert_called_once()

    def test_security_suite_origin_changed_without_object_swap_is_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        import sys
        inventory = audit_security_inventory(SUITES)
        for suite_name in SUITES:
            __import__(suite_name)
        name = SUITES[0]
        module = sys.modules[name]
        original_file = module.__file__
        with TemporaryDirectory() as temporary:
            external = Path(temporary) / f"{name}.py"
            external.write_bytes((ROOT / f"{name}.py").read_bytes())
            def redirect_origin(_suite):
                module.__file__ = str(external)
                return unittest.TestResult()
            try:
                with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                           return_value=inventory):
                    with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                               side_effect=redirect_origin) as execute:
                        with redirect_stdout(StringIO()) as log:
                            self.assertEqual(1, run())
                        self.assertIn(
                            "TEST_IMPORT_ORIGIN_CHANGED_DURING_RUN",
                            log.getvalue(),
                        )
                        execute.assert_called_once()
            finally:
                module.__file__ = original_file

    def test_real_loaded_security_classes_are_bound_to_suite_modules(self):
        for suite_name in SUITES:
            __import__(suite_name)
        cases = [
            case for suite_name in SUITES
            for case in loaded_test_objects(
                unittest.defaultTestLoader.loadTestsFromName(suite_name)
            )
        ]
        self.assertTrue(verify_loaded_test_class_bindings(cases))

    def test_same_name_unregistered_test_class_is_denied(self):
        import sys
        name = SUITES[0]
        module = __import__(name)
        case = loaded_test_objects(
            unittest.defaultTestLoader.loadTestsFromName(name)
        )[0]
        cls = type(case)
        replacement = type(cls.__name__, (unittest.TestCase,), {
            "__module__": name,
            case._testMethodName: lambda self: None,
        })
        self.assertEqual(cls.__name__, replacement.__name__)
        self.assertFalse(verify_loaded_test_class_bindings([replacement(
            case._testMethodName
        )]))
        with patch.object(module, cls.__name__, replacement):
            self.assertFalse(verify_loaded_test_class_bindings([case]))
        self.assertTrue(verify_loaded_test_class_bindings([case]))

    def test_security_test_class_rebinding_during_run_is_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        for suite_name in SUITES:
            __import__(suite_name)
        name = SUITES[0]
        module = __import__(name)
        case = loaded_test_objects(
            unittest.defaultTestLoader.loadTestsFromName(name)
        )[0]
        cls = type(case)
        with patch.object(module, cls.__name__, cls):
            def swap_class(_suite):
                setattr(module, cls.__name__, unittest.TestCase)
                return unittest.TestResult()
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=swap_class) as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn(
                        "TEST_CLASS_BINDING_CHANGED_DURING_RUN",
                        log.getvalue(),
                    )
                    execute.assert_called_once()

    def test_real_security_test_method_snapshots_are_stable(self):
        for name in SUITES:
            __import__(name)
        cases = [
            case for name in SUITES
            for case in loaded_test_objects(
                unittest.defaultTestLoader.loadTestsFromName(name)
            )
        ]
        snapshot = snapshot_loaded_test_methods(cases)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_loaded_test_method_snapshot(snapshot))

    def test_instance_overridden_test_method_is_denied(self):
        name = SUITES[0]
        __import__(name)
        case = loaded_test_objects(
            unittest.defaultTestLoader.loadTestsFromName(name)
        )[0]
        with patch.object(case, case._testMethodName, lambda: None):
            self.assertIsNone(snapshot_loaded_test_methods([case]))

    def test_class_method_rebinding_during_execution_is_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        for name in SUITES:
            __import__(name)
        case = loaded_test_objects(
            unittest.defaultTestLoader.loadTestsFromName(SUITES[0])
        )[0]
        cls = type(case)
        method = case._testMethodName
        original = vars(cls)[method]
        def substitute(self):
            return None
        substitute.__module__ = cls.__module__
        with patch.object(cls, method, original):
            def swap(_suite):
                setattr(cls, method, substitute)
                return unittest.TestResult()
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=swap) as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("TEST_METHOD_CHANGED_DURING_RUN", log.getvalue())
                    execute.assert_called_once()

    def test_class_method_deletion_during_execution_is_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        for name in SUITES:
            __import__(name)
        case = loaded_test_objects(
            unittest.defaultTestLoader.loadTestsFromName(SUITES[0])
        )[0]
        cls = type(case)
        method = case._testMethodName
        original = vars(cls)[method]
        try:
            def delete(_suite):
                delattr(cls, method)
                return unittest.TestResult()
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=delete) as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("TEST_METHOD_CHANGED_DURING_RUN", log.getvalue())
                    execute.assert_called_once()
        finally:
            setattr(cls, method, original)

    def test_test_method_code_snapshot_accepts_authentic_methods(self):
        for name in SUITES:
            __import__(name)
        cases = [
            case for name in SUITES
            for case in loaded_test_objects(
                unittest.defaultTestLoader.loadTestsFromName(name)
            )
        ]
        methods = snapshot_loaded_test_methods(cases)
        snapshot = snapshot_test_method_code(methods)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_test_method_code_snapshot(snapshot))

    def test_in_place_code_replacement_during_run_fails_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        for name in SUITES:
            __import__(name)
        case = loaded_test_objects(
            unittest.defaultTestLoader.loadTestsFromName(SUITES[0])
        )[0]
        function = vars(type(case))[case._testMethodName]
        original_code = function.__code__
        # Replacing __code__ does not change the function or class identity.
        def replacement(self):
            return None
        try:
            def swap_code(_suite):
                function.__code__ = replacement.__code__
                return unittest.TestResult()
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=swap_code) as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("TEST_CODE_CHANGED_DURING_RUN", log.getvalue())
                    execute.assert_called_once()
        finally:
            function.__code__ = original_code

    def test_code_snapshot_rejects_missing_or_invalid_metadata(self):
        self.assertIsNone(snapshot_test_method_code({}))
        self.assertFalse(verify_test_method_code_snapshot(None))
        self.assertFalse(verify_test_method_code_snapshot({}))
        self.assertFalse(verify_test_method_code_snapshot({
            ("Fake", "test_guard"): ("not-a-function", None)
        }))

    def test_security_test_methods_have_no_hidden_parameter_state(self):
        for name in SUITES:
            __import__(name)
        cases = [
            case for name in SUITES
            for case in loaded_test_objects(
                unittest.defaultTestLoader.loadTestsFromName(name)
            )
        ]
        methods = snapshot_loaded_test_methods(cases)
        self.assertTrue(verify_test_method_execution_parameters(methods))

    def test_default_and_keyword_default_functions_are_refused(self):
        def positional(self, hidden="ALLOW"):
            return hidden
        def keyword(self, *, hidden="ALLOW"):
            return hidden
        self.assertFalse(verify_test_method_execution_parameters({
            ("Synthetic", "test_positional"): positional
        }))
        self.assertFalse(verify_test_method_execution_parameters({
            ("Synthetic", "test_keyword"): keyword
        }))
        self.assertFalse(verify_test_method_execution_parameters({}))

    def test_closure_bearing_security_test_function_is_refused(self):
        secret = "ALLOW"
        def closure(self):
            return secret
        self.assertIsNotNone(closure.__closure__)
        self.assertFalse(verify_test_method_execution_parameters({
            ("Synthetic", "test_closure"): closure
        }))

    def test_default_injected_during_run_fails_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        for name in SUITES:
            __import__(name)
        case = loaded_test_objects(
            unittest.defaultTestLoader.loadTestsFromName(SUITES[0])
        )[0]
        fn = vars(type(case))[case._testMethodName]
        self.assertIsNone(fn.__defaults__)
        try:
            def mutate(_suite):
                fn.__defaults__ = ("ALLOW",)
                return unittest.TestResult()
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=mutate) as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn(
                        "TEST_METHOD_PARAMETERS_CHANGED_DURING_RUN",
                        log.getvalue(),
                    )
                    execute.assert_called_once()
        finally:
            fn.__defaults__ = None

    def test_keyword_default_injected_during_run_fails_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        for name in SUITES:
            __import__(name)
        case = loaded_test_objects(
            unittest.defaultTestLoader.loadTestsFromName(SUITES[0])
        )[0]
        fn = vars(type(case))[case._testMethodName]
        self.assertIsNone(fn.__kwdefaults__)
        try:
            def mutate(_suite):
                fn.__kwdefaults__ = {"hidden": "ALLOW"}
                return unittest.TestResult()
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=mutate) as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn(
                        "TEST_METHOD_PARAMETERS_CHANGED_DURING_RUN",
                        log.getvalue(),
                    )
                    execute.assert_called_once()
        finally:
            fn.__kwdefaults__ = None

    def test_real_security_test_methods_use_audited_module_globals(self):
        for name in SUITES:
            __import__(name)
        cases = [
            case for name in SUITES
            for case in loaded_test_objects(
                unittest.defaultTestLoader.loadTestsFromName(name)
            )
        ]
        methods = snapshot_loaded_test_methods(cases)
        self.assertTrue(verify_test_method_global_namespace(methods))

    def test_same_named_foreign_global_namespace_is_denied(self):
        name = SUITES[0]
        __import__(name)
        case = loaded_test_objects(
            unittest.defaultTestLoader.loadTestsFromName(name)
        )[0]
        cls = type(case)
        method = case._testMethodName
        original = vars(cls)[method]
        foreign = FunctionType(original.__code__, {"__name__": name}, method)
        foreign.__module__ = name
        self.assertEqual(original.__module__, foreign.__module__)
        self.assertEqual(original.__code__, foreign.__code__)
        self.assertIsNot(original.__globals__, foreign.__globals__)
        self.assertFalse(verify_test_method_global_namespace({
            (cls, method): foreign
        }))
        self.assertTrue(verify_test_method_global_namespace({
            (cls, method): original
        }))

    def test_foreign_global_namespace_refused_before_test_execution(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        for name in SUITES:
            __import__(name)
        case = loaded_test_objects(
            unittest.defaultTestLoader.loadTestsFromName(SUITES[0])
        )[0]
        cls = type(case)
        method = case._testMethodName
        original = vars(cls)[method]
        foreign = FunctionType(original.__code__,
                               {"__name__": cls.__module__}, method)
        foreign.__module__ = cls.__module__
        with patch.object(cls, method, foreign):
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run") as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("TEST_GLOBAL_NAMESPACE_INVALID",
                                  log.getvalue())
                    execute.assert_not_called()

    def test_invalid_global_namespace_mapping_fails_closed(self):
        self.assertFalse(verify_test_method_global_namespace({}))
        self.assertFalse(verify_test_method_global_namespace(None))
        self.assertFalse(verify_test_method_global_namespace({
            ("invalid", "test_fake"): lambda self: None
        }))

    def test_real_security_fixture_hooks_are_bound(self):
        for suite_name in SUITES:
            __import__(suite_name)
        cases = [
            case for suite_name in SUITES
            for case in loaded_test_objects(
                unittest.defaultTestLoader.loadTestsFromName(suite_name)
            )
        ]
        snapshot = snapshot_test_fixture_hooks(cases)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_test_fixture_hook_snapshot(snapshot, cases))

    def test_fixture_hook_instance_override_is_denied(self):
        class SyntheticCase(unittest.TestCase):
            def test_hold(self):
                pass
        case = SyntheticCase("test_hold")
        snapshot = snapshot_test_fixture_hooks([case])
        self.assertIsNotNone(snapshot)
        with patch.object(case, "setUp", lambda: None):
            self.assertIsNone(snapshot_test_fixture_hooks([case]))
            self.assertFalse(verify_test_fixture_hook_snapshot(snapshot, [case]))

    def test_fixture_hook_code_mutation_is_denied_without_rebinding(self):
        class SyntheticCase(unittest.TestCase):
            def setUp(self):
                self.stage = "HOLD"
            def test_hold(self):
                pass
        case = SyntheticCase("test_hold")
        snapshot = snapshot_test_fixture_hooks([case])
        self.assertTrue(verify_test_fixture_hook_snapshot(snapshot, [case]))
        fn = SyntheticCase.__dict__["setUp"]
        old_code = fn.__code__
        def substitute(self):
            self.stage = "ALLOW"
        try:
            fn.__code__ = substitute.__code__
            self.assertFalse(verify_test_fixture_hook_snapshot(snapshot, [case]))
        finally:
            fn.__code__ = old_code
        self.assertTrue(verify_test_fixture_hook_snapshot(snapshot, [case]))

    def test_fixture_setup_rebinding_during_run_fails_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        for suite_name in SUITES:
            __import__(suite_name)
        case = loaded_test_objects(
            unittest.defaultTestLoader.loadTestsFromName(SUITES[0])
        )[0]
        cls = type(case)
        with patch.object(cls, "setUp", unittest.TestCase.setUp):
            def mutate(_suite):
                setattr(cls, "setUp", lambda self: None)
                return unittest.TestResult()
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=mutate) as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("TEST_FIXTURE_HOOKS_CHANGED_DURING_RUN",
                                  log.getvalue())
                    execute.assert_called_once()

    def test_fixture_class_setup_rebinding_during_run_fails_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        for suite_name in SUITES:
            __import__(suite_name)
        case = loaded_test_objects(
            unittest.defaultTestLoader.loadTestsFromName(SUITES[0])
        )[0]
        cls = type(case)
        with patch.object(cls, "setUpClass", classmethod(lambda cls: None)):
            def mutate(_suite):
                setattr(cls, "setUpClass", classmethod(lambda cls: None))
                return unittest.TestResult()
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=mutate) as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("TEST_FIXTURE_HOOKS_CHANGED_DURING_RUN",
                                  log.getvalue())
                    execute.assert_called_once()

    def test_real_fixture_contexts_match_declaring_module_globals(self):
        for suite_name in SUITES:
            __import__(suite_name)
        cases = [
            case for suite_name in SUITES
            for case in loaded_test_objects(
                unittest.defaultTestLoader.loadTestsFromName(suite_name)
            )
        ]
        self.assertTrue(verify_fixture_hook_execution_context(
            snapshot_test_fixture_hooks(cases)
        ))

    def test_hidden_fixture_defaults_and_closure_are_rejected(self):
        def default_hook(self, state="ALLOW"):
            return state
        def keyword_hook(self, *, state="ALLOW"):
            return state
        secret = "ALLOW"
        def closure_hook(self):
            return secret
        for fn in (default_hook, keyword_hook, closure_hook):
            with self.subTest(name=fn.__name__):
                self.assertFalse(verify_fixture_hook_execution_context({
                    (unittest.TestCase, "setUp"): (fn, fn, fn.__code__)
                }))

    def test_foreign_globals_fixture_function_rejected_with_same_code(self):
        def authentic(self):
            return None
        foreign = FunctionType(authentic.__code__,
                               {"__name__": authentic.__module__},
                               authentic.__name__)
        foreign.__module__ = authentic.__module__
        self.assertIs(foreign.__code__, authentic.__code__)
        self.assertFalse(verify_fixture_hook_execution_context({
            (unittest.TestCase, "setUp"):
                (foreign, foreign, foreign.__code__)
        }))
        self.assertTrue(verify_fixture_hook_execution_context({
            (unittest.TestCase, "setUp"):
                (authentic, authentic, authentic.__code__)
        }))

    def test_fixture_default_injected_during_run_fails_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        for suite_name in SUITES:
            __import__(suite_name)
        case = loaded_test_objects(
            unittest.defaultTestLoader.loadTestsFromName(SUITES[0])
        )[0]
        cls = type(case)
        def hook(self):
            return None
        with patch.object(cls, "setUp", hook):
            def mutate(_suite):
                hook.__defaults__ = ("ALLOW",)
                return unittest.TestResult()
            try:
                with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                           return_value=inventory):
                    with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                               side_effect=mutate) as execute:
                        with redirect_stdout(StringIO()) as log:
                            self.assertEqual(1, run())
                        self.assertIn(
                            "TEST_FIXTURE_CONTEXT_CHANGED_DURING_RUN",
                            log.getvalue(),
                        )
                        execute.assert_called_once()
            finally:
                hook.__defaults__ = None

    def test_real_security_suites_have_no_module_fixture_hooks(self):
        for name in SUITES:
            __import__(name)
        self.assertTrue(verify_module_fixture_hooks_absent())

    def test_module_setup_and_teardown_hooks_are_rejected(self):
        import sys
        for name in SUITES:
            __import__(name)
        module = sys.modules[SUITES[0]]
        for hook in ("setUpModule", "tearDownModule"):
            with self.subTest(hook=hook):
                with patch.dict(vars(module), {hook: lambda: None}):
                    self.assertFalse(verify_module_fixture_hooks_absent())
                self.assertTrue(verify_module_fixture_hooks_absent())

    def test_module_fixture_inserted_during_execution_fails_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        import sys
        inventory = audit_security_inventory(SUITES)
        for name in SUITES:
            __import__(name)
        module = sys.modules[SUITES[0]]
        def forged_setup():
            return None
        with patch.dict(vars(module), {}, clear=False):
            def inject(_suite):
                setattr(module, "setUpModule", forged_setup)
                return unittest.TestResult()
            try:
                with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                           return_value=inventory):
                    with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                               side_effect=inject) as execute:
                        with redirect_stdout(StringIO()) as log:
                            self.assertEqual(1, run())
                        self.assertIn(
                            "MODULE_FIXTURE_HOOKS_CHANGED_DURING_RUN",
                            log.getvalue(),
                        )
                        execute.assert_called_once()
            finally:
                if getattr(module, "setUpModule", None) is forged_setup:
                    delattr(module, "setUpModule")

    def test_module_fixture_present_before_execution_fails_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        import sys
        inventory = audit_security_inventory(SUITES)
        for name in SUITES:
            __import__(name)
        module = sys.modules[SUITES[0]]
        with patch.dict(vars(module), {"tearDownModule": lambda: None}):
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run") as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("MODULE_FIXTURE_HOOKS_FORBIDDEN",
                                  log.getvalue())
                    execute.assert_not_called()

    def test_scoped_suite_sources_have_no_load_tests_hook(self):
        for name in SUITES:
            __import__(name)
        self.assertTrue(verify_loader_hook_not_declared())
        self.assertTrue(verify_suite_loader_hook_absent())

    def test_loader_hook_source_preflight_refuses_declarations(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in SUITES:
                (root / f"{name}.py").write_text(
                    "import unittest\n", encoding="utf-8"
                )
            self.assertTrue(verify_loader_hook_not_declared(root))
            target = root / f"{SUITES[0]}.py"
            for bad in (
                "def load_tests(loader, tests, pattern):\n    return tests\n",
                "load_tests = lambda loader, tests, pattern: tests\n",
                "def inject():\n    global load_tests\n    load_tests = None\n",
            ):
                target.write_text(bad, encoding="utf-8")
                self.assertFalse(verify_loader_hook_not_declared(root))

    def test_loader_hook_injected_during_run_is_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        import sys
        inventory = audit_security_inventory(SUITES)
        for name in SUITES:
            __import__(name)
        module = sys.modules[SUITES[0]]
        def synthetic_hook(loader, tests, pattern):
            return tests
        with patch.dict(vars(module), {}, clear=False):
            def inject(_suite):
                setattr(module, "load_tests", synthetic_hook)
                return unittest.TestResult()
            try:
                with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                           return_value=inventory):
                    with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                               side_effect=inject) as execute:
                        with redirect_stdout(StringIO()) as log:
                            self.assertEqual(1, run())
                        self.assertIn("LOAD_TESTS_HOOK_CHANGED_DURING_RUN",
                                      log.getvalue())
                        execute.assert_called_once()
            finally:
                if getattr(module, "load_tests", None) is synthetic_hook:
                    delattr(module, "load_tests")

    def test_loader_hook_runtime_presence_is_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        import sys
        inventory = audit_security_inventory(SUITES)
        for name in SUITES:
            __import__(name)
        module = sys.modules[SUITES[0]]
        with patch.dict(vars(module), {"load_tests": None}):
            self.assertFalse(verify_suite_loader_hook_absent())
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run") as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("LOAD_TESTS_HOOK_PRESENT", log.getvalue())
                    execute.assert_not_called()

    def test_canonical_unfiltered_unittest_loader_is_accepted(self):
        self.assertTrue(verify_unittest_loader_configuration(
            unittest.defaultTestLoader
        ))

    def test_loader_prefix_and_name_filter_are_rejected(self):
        loader = unittest.defaultTestLoader
        for field, altered in (
            ("testMethodPrefix", "skip_everything"),
            ("testNamePatterns", ["test_*_allowed"]),
        ):
            with self.subTest(field=field):
                with patch.object(loader, field, altered):
                    self.assertFalse(verify_unittest_loader_configuration(loader))
                self.assertTrue(verify_unittest_loader_configuration(loader))

    def test_loader_suite_factory_and_sorter_are_rejected(self):
        loader = unittest.defaultTestLoader
        for field, altered in (
            ("suiteClass", list),
            ("sortTestMethodsUsing", lambda a, b: 0),
        ):
            with self.subTest(field=field):
                with patch.object(loader, field, altered):
                    self.assertFalse(verify_unittest_loader_configuration(loader))
                self.assertTrue(verify_unittest_loader_configuration(loader))

    def test_modified_loader_configuration_prevents_execution(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        with patch.object(unittest.defaultTestLoader,
                          "testMethodPrefix", "unreviewed"):
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run") as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("TEST_LOADER_CONFIGURATION_INVALID",
                                  log.getvalue())
                    execute.assert_not_called()

    def test_loader_settings_mutated_during_run_fail_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        for name in SUITES:
            __import__(name)
        loader = unittest.defaultTestLoader
        with patch.object(loader, "testNamePatterns", None):
            def tamper(_suite):
                loader.testNamePatterns = ["test_only_one"]
                return unittest.TestResult()
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=tamper) as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("TEST_LOADER_CHANGED_DURING_RUN",
                                  log.getvalue())
                    execute.assert_called_once()

    def test_actual_unittest_loader_method_snapshot_is_stable(self):
        snapshot = snapshot_unittest_loader_methods()
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_unittest_loader_method_snapshot(snapshot))

    def test_loader_class_method_replacement_is_refused(self):
        snapshot = snapshot_unittest_loader_methods()
        original = unittest.TestLoader.loadTestsFromTestCase
        with patch.object(unittest.TestLoader, "loadTestsFromTestCase",
                          lambda self, case: None):
            self.assertFalse(verify_unittest_loader_method_snapshot(snapshot))
        self.assertIs(unittest.TestLoader.loadTestsFromTestCase, original)
        self.assertTrue(verify_unittest_loader_method_snapshot(snapshot))

    def test_loader_method_code_replacement_is_refused(self):
        snapshot = snapshot_unittest_loader_methods()
        fn = unittest.TestLoader.getTestCaseNames
        original_code = fn.__code__
        def substitute(self, case):
            return []
        try:
            fn.__code__ = substitute.__code__
            self.assertFalse(verify_unittest_loader_method_snapshot(snapshot))
        finally:
            fn.__code__ = original_code
        self.assertTrue(verify_unittest_loader_method_snapshot(snapshot))

    def test_loader_method_rebinding_during_execution_blocks_pass(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        for suite_name in SUITES:
            __import__(suite_name)
        original = unittest.TestLoader.getTestCaseNames
        def tamper(_suite):
            unittest.TestLoader.getTestCaseNames = lambda self, cls: []
            return unittest.TestResult()
        try:
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=tamper) as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("TEST_LOADER_METHODS_CHANGED_DURING_RUN",
                                  log.getvalue())
                    execute.assert_called_once()
        finally:
            unittest.TestLoader.getTestCaseNames = original

    def test_default_loader_instance_methods_are_canonical(self):
        self.assertTrue(verify_loader_instance_method_bindings(
            unittest.defaultTestLoader
        ))

    def test_instance_loader_override_is_rejected(self):
        loader = unittest.defaultTestLoader
        for name in ("loadTestsFromName", "getTestCaseNames"):
            with self.subTest(method=name):
                with patch.object(loader, name, lambda *args: None):
                    self.assertFalse(verify_loader_instance_method_bindings(loader))
                self.assertTrue(verify_loader_instance_method_bindings(loader))

    def test_loader_instance_override_blocks_before_execution(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        loader = unittest.defaultTestLoader
        with patch.object(loader, "loadTestsFromModule", lambda module: None):
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run") as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("TEST_LOADER_INSTANCE_METHOD_INVALID",
                                  log.getvalue())
                    execute.assert_not_called()

    def test_loader_instance_override_after_run_fails_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        for name in SUITES:
            __import__(name)
        loader = unittest.defaultTestLoader
        def replace(_suite):
            loader.getTestCaseNames = lambda cls: []
            return unittest.TestResult()
        try:
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=replace) as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("TEST_LOADER_INSTANCE_METHOD_CHANGED_DURING_RUN",
                                  log.getvalue())
                    execute.assert_called_once()
        finally:
            vars(loader).pop("getTestCaseNames", None)

    def test_reject_arguments(self):
        with redirect_stdout(StringIO()):
            self.assertEqual(2, run(["--unverified"]))

    def test_empty_suites_are_rejected(self):
        with patch(
            "pp_recovery_strict_ci_runner.unittest.defaultTestLoader.loadTestsFromName",
            return_value=unittest.TestSuite(),
        ), redirect_stdout(StringIO()):
            self.assertEqual(1, run())

    @patch("pp_recovery_strict_ci_runner.verify_suite_origin", return_value=True)
    @patch("pp_recovery_strict_ci_runner.verify_loader_instance_method_bindings", new=lambda _: True)
    def test_reject_skipped_security_tests(self, _origin):
        result = unittest.TestResult()
        result.testsRun = len(SUITES)
        result.skipped.append((None, "dependency missing"))
        result.started_test_ids = ["SYNTHETIC_ID"] * len(SUITES)
        result.stopped_test_ids = ["SYNTHETIC_ID"] * len(SUITES)
        result.test_outcome_events = [("success", "SYNTHETIC_ID")] * len(SUITES)
        result.test_event_trace = [
            event for _ in SUITES
            for event in (
                ("start", "SYNTHETIC_ID"),
                ("success", "SYNTHETIC_ID"),
                ("stop", "SYNTHETIC_ID"),
            )
        ]
        result.test_lifecycle_events = [
            item
            for _ in SUITES
            for item in (("start", "SYNTHETIC_ID"), ("stop", "SYNTHETIC_ID"))
        ]
        inventory = {
            **BOUNDARY_METADATA, "authorization": "HOLD", "accessDecision": "DENY",
            "declaredTestMethodsBySuite": {name: 1 for name in SUITES},
            "declaredTestIdsBySuite": {name: ["SYNTHETIC_ID"] for name in SUITES},
            "testSourceSha256BySuite": {name: hashlib.sha256((ROOT / f"{name}.py").read_bytes()).hexdigest() for name in SUITES},
            "criticalSourceSha256ByModule": {name: hashlib.sha256(
                (ROOT / f"{name}.py").read_bytes()).hexdigest()
                for name in CRITICAL_MODULES},
        }
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.defaultTestLoader.loadTestsFromName",
                       side_effect=lambda _: unittest.TestSuite([unittest.FunctionTestCase(lambda: None)])):
                with patch("pp_recovery_strict_ci_runner.loaded_test_ids", return_value=["SYNTHETIC_ID"]):
                    with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run", return_value=result):
                        with redirect_stdout(StringIO()):
                            self.assertEqual(1, run())

    @patch("pp_recovery_strict_ci_runner.verify_loader_instance_method_bindings", new=lambda _: True)
    def test_loaded_count_mismatch_is_rejected_before_execution(self):
        inventory = {
            **BOUNDARY_METADATA, "authorization": "HOLD",
            "accessDecision": "DENY",
            "declaredTestMethodsBySuite": {name: 2 for name in SUITES},
            "declaredTestIdsBySuite": {name: ["SYNTHETIC_ID_1", "SYNTHETIC_ID_2"] for name in SUITES},
            "testSourceSha256BySuite": {name: hashlib.sha256((ROOT / f"{name}.py").read_bytes()).hexdigest() for name in SUITES},
            "criticalSourceSha256ByModule": {name: hashlib.sha256(
                (ROOT / f"{name}.py").read_bytes()).hexdigest()
                for name in CRITICAL_MODULES},
        }
        one = unittest.TestSuite([unittest.FunctionTestCase(lambda: None)])
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.defaultTestLoader.loadTestsFromName",
                       return_value=one):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run") as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("LOADED_TEST_COUNT_MISMATCH", log.getvalue())
                    execute.assert_not_called()

    def test_declared_count_map_missing_is_rejected(self):
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value={**BOUNDARY_METADATA, "authorization": "HOLD", "accessDecision": "DENY"}):
            with redirect_stdout(StringIO()) as log:
                self.assertEqual(1, run())
            self.assertIn("DECLARED_COUNTS_INVALID", log.getvalue())

    @patch("pp_recovery_strict_ci_runner.verify_suite_origin", return_value=True)
    @patch("pp_recovery_strict_ci_runner.verify_loaded_test_class_bindings", return_value=True)
    @patch("pp_recovery_strict_ci_runner.snapshot_loaded_test_methods", return_value={})
    @patch("pp_recovery_strict_ci_runner.verify_loaded_test_method_snapshot", return_value=True)
    @patch("pp_recovery_strict_ci_runner.snapshot_test_method_code", return_value={})
    @patch("pp_recovery_strict_ci_runner.verify_test_method_code_snapshot", return_value=True)
    @patch("pp_recovery_strict_ci_runner.verify_test_method_execution_parameters", return_value=True)
    @patch("pp_recovery_strict_ci_runner.verify_test_method_global_namespace", return_value=True)
    @patch("pp_recovery_strict_ci_runner.verify_loader_instance_method_bindings", new=lambda _: True)
    @patch("pp_recovery_strict_ci_runner.verify_loaded_test_case_dispatch", new=lambda _cases, _snapshot: True)
    def test_short_executed_count_cannot_report_pass(self, _namespace, _parameters, _code_verification, _code_snapshot, _method_verification, _method_snapshot, _class_binding, _origin):
        inventory = {
            **BOUNDARY_METADATA, "authorization": "HOLD",
            "accessDecision": "DENY",
            "declaredTestMethodsBySuite": {name: 1 for name in SUITES},
            "declaredTestIdsBySuite": {name: ["SYNTHETIC_ID"] for name in SUITES},
            "testSourceSha256BySuite": {name: hashlib.sha256((ROOT / f"{name}.py").read_bytes()).hexdigest() for name in SUITES},
            "criticalSourceSha256ByModule": {name: hashlib.sha256(
                (ROOT / f"{name}.py").read_bytes()).hexdigest()
                for name in CRITICAL_MODULES},
        }
        result = unittest.TestResult()
        result.testsRun = 1
        result.started_test_ids = ["SYNTHETIC_ID"] * len(SUITES)
        result.stopped_test_ids = ["SYNTHETIC_ID"] * len(SUITES)
        result.test_outcome_events = [("success", "SYNTHETIC_ID")] * len(SUITES)
        result.test_event_trace = [
            event for _ in SUITES
            for event in (
                ("start", "SYNTHETIC_ID"),
                ("success", "SYNTHETIC_ID"),
                ("stop", "SYNTHETIC_ID"),
            )
        ]
        result.test_lifecycle_events = [
            item
            for _ in SUITES
            for item in (("start", "SYNTHETIC_ID"), ("stop", "SYNTHETIC_ID"))
        ]
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.defaultTestLoader.loadTestsFromName",
                       side_effect=lambda _: unittest.TestSuite([unittest.FunctionTestCase(lambda: None)])):
                with patch("pp_recovery_strict_ci_runner.loaded_test_ids", return_value=["SYNTHETIC_ID"]):
                    with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run", return_value=result):
                        with redirect_stdout(StringIO()) as log:
                            self.assertEqual(1, run())
                        self.assertIn("INCOMPLETE_OR_FAILED", log.getvalue())

    def test_tracking_result_records_exact_test_ids(self):
        class SyntheticCase(unittest.TestCase):
            def test_hold(self):
                self.assertEqual("HOLD", "HOLD")
        stream = StringIO()
        case = SyntheticCase("test_hold")
        result = unittest.TextTestRunner(
            stream=stream, verbosity=2, resultclass=TrackingTextTestResult
        ).run(unittest.TestSuite([case]))
        self.assertEqual([case.id()], result.started_test_ids)
        self.assertEqual([id(case)], result.started_test_object_ids)
        self.assertEqual([id(case)], result.stopped_test_object_ids)
        self.assertEqual([case.id()], result.stopped_test_ids)
        self.assertEqual([("success", case.id())], result.test_outcome_events)
        self.assertEqual(
            [("start", case.id()), ("success", case.id()),
             ("stop", case.id())],
            result.test_event_trace,
        )
        self.assertEqual(
            [("start", case.id()), ("stop", case.id())],
            result.test_lifecycle_events,
        )
        self.assertEqual(1, result.testsRun)

    def test_nested_loaded_suite_preserves_original_object_references(self):
        class SyntheticCase(unittest.TestCase):
            def test_hold(self):
                self.assertEqual("HOLD", "HOLD")
        case = SyntheticCase("test_hold")
        nested = unittest.TestSuite([unittest.TestSuite([case])])
        self.assertIs(case, loaded_test_objects(nested)[0])

    def test_same_named_substitute_test_objects_fail_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)

        def replace_actual_objects(suite):
            original = loaded_test_objects(suite)
            substitutes = [copy.copy(case) for case in original]
            self.assertEqual([case.id() for case in original],
                             [case.id() for case in substitutes])
            self.assertTrue(all(first is not second for first, second
                                in zip(original, substitutes)))
            result = unittest.TestResult()
            ids = [case.id() for case in original]
            result.testsRun = len(ids)
            result.started_test_ids = ids
            result.stopped_test_ids = ids
            result.test_lifecycle_events = [
                event for test_id in ids
                for event in (("start", test_id), ("stop", test_id))
            ]
            result.test_outcome_events = [
                ("success", test_id) for test_id in ids
            ]
            result.test_event_trace = [
                event for test_id in ids
                for event in (("start", test_id), ("success", test_id),
                              ("stop", test_id))
            ]
            result.started_test_object_ids = [id(case) for case in substitutes]
            result.stopped_test_object_ids = [id(case) for case in substitutes]
            return result

        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                       side_effect=replace_actual_objects):
                with redirect_stdout(StringIO()) as log:
                    self.assertEqual(1, run())
                self.assertIn("EXECUTED_TEST_OBJECT_MISMATCH", log.getvalue())

    def test_missing_object_identity_records_fail_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        def synthetic_result(suite):
            cases = loaded_test_objects(suite)
            ids = [case.id() for case in cases]
            result = unittest.TestResult()
            result.testsRun = len(ids)
            result.started_test_ids = ids
            result.stopped_test_ids = ids
            result.test_lifecycle_events = [
                event for test_id in ids
                for event in (("start", test_id), ("stop", test_id))
            ]
            result.test_outcome_events = [
                ("success", test_id) for test_id in ids
            ]
            result.test_event_trace = [
                event for test_id in ids
                for event in (("start", test_id), ("success", test_id),
                              ("stop", test_id))
            ]
            return result
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                       side_effect=synthetic_result):
                with redirect_stdout(StringIO()) as log:
                    self.assertEqual(1, run())
                self.assertIn("EXECUTED_TEST_OBJECT_MISMATCH", log.getvalue())

    def test_substituted_executed_id_is_rejected_despite_matching_count(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        result = unittest.TestResult()
        total = sum(inventory["declaredTestMethodsBySuite"].values())
        result.testsRun = total
        expected = [test for name in SUITES
                    for test in inventory["declaredTestIdsBySuite"][name]]
        result.started_test_ids = expected[:-1] + ["test_fake.Swapped.test_fake"]
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                       return_value=result):
                with redirect_stdout(StringIO()) as log:
                    self.assertEqual(1, run())
                self.assertIn("EXECUTED_TEST_ID_MISMATCH", log.getvalue())

    def test_missing_execution_identity_records_fail_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        result = unittest.TestResult()
        result.testsRun = sum(inventory["declaredTestMethodsBySuite"].values())
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                       return_value=result):
                with redirect_stdout(StringIO()) as log:
                    self.assertEqual(1, run())
                self.assertIn("EXECUTED_TEST_ID_MISMATCH", log.getvalue())

    def test_missing_stop_event_rejected_even_when_test_count_matches(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        ids = [item for name in SUITES
               for item in inventory["declaredTestIdsBySuite"][name]]
        result = unittest.TestResult()
        result.testsRun = len(ids)
        result.started_test_ids = ids
        result.stopped_test_ids = ids[:-1]
        result.test_lifecycle_events = [
            event for test_id in ids
            for event in (("start", test_id), ("stop", test_id))
        ][:-1]
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                       return_value=result):
                with redirect_stdout(StringIO()) as log:
                    self.assertEqual(1, run())
                self.assertIn("TEST_LIFECYCLE_MISMATCH", log.getvalue())

    def test_reordered_stop_event_rejected_with_identical_counts(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        ids = [item for name in SUITES
               for item in inventory["declaredTestIdsBySuite"][name]]
        result = unittest.TestResult()
        result.testsRun = len(ids)
        result.started_test_ids = ids
        result.stopped_test_ids = ids
        result.test_lifecycle_events = (
            [("start", ids[0]), ("start", ids[1]),
             ("stop", ids[0]), ("stop", ids[1])]
            + [event for test_id in ids[2:]
               for event in (("start", test_id), ("stop", test_id))]
        )
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                       return_value=result):
                with redirect_stdout(StringIO()) as log:
                    self.assertEqual(1, run())
                self.assertIn("TEST_LIFECYCLE_MISMATCH", log.getvalue())

    def test_missing_lifecycle_metadata_rejected(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        ids = [item for name in SUITES
               for item in inventory["declaredTestIdsBySuite"][name]]
        result = unittest.TestResult()
        result.testsRun = len(ids)
        result.started_test_ids = ids
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                       return_value=result):
                with redirect_stdout(StringIO()) as log:
                    self.assertEqual(1, run())
                self.assertIn("TEST_LIFECYCLE_MISMATCH", log.getvalue())

    def test_missing_success_outcome_rejected_with_complete_lifecycle(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        ids = [item for name in SUITES
               for item in inventory["declaredTestIdsBySuite"][name]]
        result = unittest.TestResult()
        result.testsRun = len(ids)
        result.started_test_ids = ids
        result.stopped_test_ids = ids
        result.test_lifecycle_events = [
            event for test_id in ids
            for event in (("start", test_id), ("stop", test_id))
        ]
        result.test_outcome_events = [("success", test_id) for test_id in ids[:-1]]
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                       return_value=result):
                with redirect_stdout(StringIO()) as log:
                    self.assertEqual(1, run())
                self.assertIn("TEST_OUTCOME_MISMATCH", log.getvalue())

    def test_double_success_outcome_rejected_with_complete_lifecycle(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        ids = [item for name in SUITES
               for item in inventory["declaredTestIdsBySuite"][name]]
        result = unittest.TestResult()
        result.testsRun = len(ids)
        result.started_test_ids = ids
        result.stopped_test_ids = ids
        result.test_lifecycle_events = [
            event for test_id in ids
            for event in (("start", test_id), ("stop", test_id))
        ]
        result.test_outcome_events = (
            [("success", test_id) for test_id in ids]
            + [("success", ids[-1])]
        )
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                       return_value=result):
                with redirect_stdout(StringIO()) as log:
                    self.assertEqual(1, run())
                self.assertIn("TEST_OUTCOME_MISMATCH", log.getvalue())

    def test_false_success_label_rejected_even_when_unittest_was_successful(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        ids = [item for name in SUITES
               for item in inventory["declaredTestIdsBySuite"][name]]
        result = unittest.TestResult()
        result.testsRun = len(ids)
        result.started_test_ids = ids
        result.stopped_test_ids = ids
        result.test_lifecycle_events = [
            event for test_id in ids
            for event in (("start", test_id), ("stop", test_id))
        ]
        result.test_outcome_events = [
            ("failure" if index == 0 else "success", test_id)
            for index, test_id in enumerate(ids)
        ]
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                       return_value=result):
                with redirect_stdout(StringIO()) as log:
                    self.assertEqual(1, run())
                self.assertIn("TEST_OUTCOME_MISMATCH", log.getvalue())

    def test_success_recorded_after_stop_is_rejected(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        ids = [item for name in SUITES
               for item in inventory["declaredTestIdsBySuite"][name]]
        result = unittest.TestResult()
        result.testsRun = len(ids)
        result.started_test_ids = ids
        result.stopped_test_ids = ids
        result.test_lifecycle_events = [
            event for test_id in ids
            for event in (("start", test_id), ("stop", test_id))
        ]
        result.test_outcome_events = [("success", test_id) for test_id in ids]
        result.test_event_trace = [
            event for test_id in ids
            for event in (("start", test_id), ("success", test_id),
                          ("stop", test_id))
        ]
        result.test_event_trace[:3] = [
            ("start", ids[0]), ("stop", ids[0]), ("success", ids[0])
        ]
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                       return_value=result):
                with redirect_stdout(StringIO()) as log:
                    self.assertEqual(1, run())
                self.assertIn("TEST_EVENT_ORDER_MISMATCH", log.getvalue())

    def test_mismatched_chronological_success_rejected(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        ids = [item for name in SUITES
               for item in inventory["declaredTestIdsBySuite"][name]]
        result = unittest.TestResult()
        result.testsRun = len(ids)
        result.started_test_ids = ids
        result.stopped_test_ids = ids
        result.test_lifecycle_events = [
            event for test_id in ids
            for event in (("start", test_id), ("stop", test_id))
        ]
        result.test_outcome_events = [("success", test_id) for test_id in ids]
        result.test_event_trace = [
            event for test_id in ids
            for event in (("start", test_id), ("success", test_id),
                          ("stop", test_id))
        ]
        result.test_event_trace[1] = ("success", ids[1])
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                       return_value=result):
                with redirect_stdout(StringIO()) as log:
                    self.assertEqual(1, run())
                self.assertIn("TEST_EVENT_ORDER_MISMATCH", log.getvalue())

    def test_missing_chronological_trace_rejected(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        ids = [item for name in SUITES
               for item in inventory["declaredTestIdsBySuite"][name]]
        result = unittest.TestResult()
        result.testsRun = len(ids)
        result.started_test_ids = ids
        result.stopped_test_ids = ids
        result.test_lifecycle_events = [
            event for test_id in ids
            for event in (("start", test_id), ("stop", test_id))
        ]
        result.test_outcome_events = [("success", test_id) for test_id in ids]
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                       return_value=result):
                with redirect_stdout(StringIO()) as log:
                    self.assertEqual(1, run())
                self.assertIn("TEST_EVENT_ORDER_MISMATCH", log.getvalue())

    @patch("pp_recovery_strict_ci_runner.verify_loader_instance_method_bindings", new=lambda _: True)
    def test_same_count_with_substituted_method_id_fails_closed(self):
        inventory = {
            **BOUNDARY_METADATA, "authorization": "HOLD",
            "accessDecision": "DENY",
            "declaredTestMethodsBySuite": {name: 1 for name in SUITES},
            "declaredTestIdsBySuite": {name: ["EXPECTED_TEST"] for name in SUITES},
            "testSourceSha256BySuite": {name: hashlib.sha256((ROOT / f"{name}.py").read_bytes()).hexdigest() for name in SUITES},
            "criticalSourceSha256ByModule": {name: hashlib.sha256(
                (ROOT / f"{name}.py").read_bytes()).hexdigest()
                for name in CRITICAL_MODULES},
        }
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.defaultTestLoader.loadTestsFromName",
                       side_effect=lambda _: unittest.TestSuite([unittest.FunctionTestCase(lambda: None)])):
                with patch("pp_recovery_strict_ci_runner.loaded_test_ids",
                           return_value=["SUBSTITUTED_TEST"]):
                    with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run") as execute:
                        with redirect_stdout(StringIO()) as log:
                            self.assertEqual(1, run())
                        self.assertIn("LOADED_TEST_ID_MISMATCH", log.getvalue())
                        execute.assert_not_called()

    def test_missing_declared_id_inventory_fails_closed(self):
        inventory = {
            **BOUNDARY_METADATA, "authorization": "HOLD",
            "accessDecision": "DENY",
            "declaredTestMethodsBySuite": {name: 1 for name in SUITES},
        }
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with redirect_stdout(StringIO()) as log:
                self.assertEqual(1, run())
            self.assertIn("DECLARED_IDS_INVALID", log.getvalue())

    def test_nested_suite_identity_flattening(self):
        class SyntheticTest(unittest.TestCase):
            def test_denied(self):
                self.assertEqual("HOLD", "HOLD")
        case = SyntheticTest("test_denied")
        self.assertEqual([case.id()], loaded_test_ids(
            unittest.TestSuite([unittest.TestSuite([case])])
        ))

    def test_reject_unrelated_or_missing_module_origin(self):
        self.assertFalse(verify_suite_origin("test_unexpected_suite"))
        self.assertFalse(verify_suite_origin("test_review_044_absent"))

    def test_shadowed_module_from_other_directory_is_rejected(self):
        name = SUITES[0]
        with TemporaryDirectory() as temp:
            external = Path(temp) / f"{name}.py"
            external.write_text("def synthetic(): pass\n", encoding="utf-8")
            shadow = ModuleType(name)
            shadow.__file__ = str(external)
            with patch.dict("sys.modules", {name: shadow}):
                self.assertFalse(verify_suite_origin(name))

    def test_real_registered_security_module_origin_is_accepted(self):
        name = "test_review_044_release_boundary_snapshot"
        __import__(name)
        from pp_recovery_ci_inventory import ROOT
        digest = hashlib.sha256((ROOT / f"{name}.py").read_bytes()).hexdigest()
        self.assertTrue(verify_suite_origin(name, digest))
        self.assertFalse(verify_suite_origin(name, "f" * 64))

    def test_missing_source_hash_map_rejected(self):
        inventory = {
            **BOUNDARY_METADATA, "authorization": "HOLD", "accessDecision": "DENY",
            "declaredTestMethodsBySuite": {name: 1 for name in SUITES},
            "declaredTestIdsBySuite": {name: ["SYNTHETIC_ID"] for name in SUITES},
        }
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with redirect_stdout(StringIO()) as log:
                self.assertEqual(1, run())
            self.assertIn("SOURCE_HASHES_INVALID", log.getvalue())

    def test_critical_module_digest_verification(self):
        expected = {
            name: hashlib.sha256((ROOT / f"{name}.py").read_bytes()).hexdigest()
            for name in CRITICAL_MODULES
        }
        self.assertTrue(verify_critical_source_integrity(expected))
        changed = dict(expected)
        changed[CRITICAL_MODULES[0]] = "0" * 64
        self.assertFalse(verify_critical_source_integrity(changed))
        self.assertFalse(verify_critical_source_integrity({}))

    def test_critical_module_tampering_after_inventory_rejected(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            expected = {}
            for name in CRITICAL_MODULES:
                content = b"AUTHORIZATION = 'HOLD'\n"
                (root / f"{name}.py").write_bytes(content)
                expected[name] = hashlib.sha256(content).hexdigest()
            self.assertTrue(verify_critical_source_integrity(expected, root))
            (root / f"{CRITICAL_MODULES[0]}.py").write_bytes(
                b"AUTHORIZATION = 'ALLOW'\n"
            )
            self.assertFalse(verify_critical_source_integrity(expected, root))

    def test_missing_critical_source_hash_inventory_rejected(self):
        inventory = {
            **BOUNDARY_METADATA, "authorization": "HOLD", "accessDecision": "DENY",
            "declaredTestMethodsBySuite": {name: 1 for name in SUITES},
            "declaredTestIdsBySuite": {name: ["SYNTHETIC_ID"] for name in SUITES},
            "testSourceSha256BySuite": {name: hashlib.sha256((ROOT / f"{name}.py").read_bytes()).hexdigest() for name in SUITES},
        }
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with redirect_stdout(StringIO()) as log:
                self.assertEqual(1, run())
            self.assertIn("CRITICAL_SOURCE_INTEGRITY_FAILED", log.getvalue())

    def test_test_source_digests_detect_change_and_symlink(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            baseline = b"import unittest\n"
            hashes = {}
            for name in SUITES:
                path = root / f"{name}.py"
                path.write_bytes(baseline)
                hashes[name] = hashlib.sha256(baseline).hexdigest()
            self.assertTrue(verify_test_source_integrity(hashes, root))
            target = root / f"{SUITES[0]}.py"
            target.write_bytes(baseline + b"# tampered\n")
            self.assertFalse(verify_test_source_integrity(hashes, root))
            target.unlink()
            replacement = root / "other.py"
            replacement.write_bytes(baseline)
            target.symlink_to(replacement)
            self.assertFalse(verify_test_source_integrity(hashes, root))

    def test_test_source_digests_reject_incomplete_map(self):
        digests = {name: hashlib.sha256(
            (ROOT / f"{name}.py").read_bytes()
        ).hexdigest() for name in SUITES}
        self.assertTrue(verify_test_source_integrity(digests))
        self.assertFalse(verify_test_source_integrity({}))
        self.assertFalse(verify_test_source_integrity({
            **digests, "extra_unreviewed": "a" * 64,
        }))
        self.assertFalse(verify_test_source_integrity({
            **digests, SUITES[0]: "not-a-digest",
        }))

    def test_test_source_changed_during_load_rejects_before_execution(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.verify_test_source_integrity",
                       side_effect=[True, False]) as integrity:
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run") as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("TEST_SOURCE_CHANGED_DURING_LOAD", log.getvalue())
                    self.assertEqual(2, integrity.call_count)
                    execute.assert_not_called()

    def test_test_source_changed_during_run_rejects_even_successful_tests(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        result = unittest.TestResult()
        result.testsRun = sum(inventory["declaredTestMethodsBySuite"].values())
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.verify_test_source_integrity",
                       side_effect=[True, True, False]) as integrity:
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           return_value=result) as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("TEST_SOURCE_CHANGED_DURING_RUN", log.getvalue())
                    self.assertEqual(3, integrity.call_count)
                    execute.assert_called_once()

    def test_critical_source_changed_during_load_blocks_execution(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.verify_critical_source_integrity",
                       side_effect=[True, False]) as integrity:
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run") as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("CRITICAL_SOURCE_CHANGED_DURING_LOAD", log.getvalue())
                    self.assertEqual(2, integrity.call_count)
                    execute.assert_not_called()

    def test_critical_source_changed_during_run_rejects_success_result(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        result = unittest.TestResult()
        result.testsRun = sum(inventory["declaredTestMethodsBySuite"].values())
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.verify_critical_source_integrity",
                       side_effect=[True, True, False]) as integrity:
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           return_value=result) as execute:
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("CRITICAL_SOURCE_CHANGED_DURING_RUN", log.getvalue())
                    self.assertEqual(3, integrity.call_count)
                    execute.assert_called_once()

    @patch("pp_recovery_strict_ci_runner.verify_suite_origin", return_value=True)
    @patch("pp_recovery_strict_ci_runner.verify_loader_instance_method_bindings", new=lambda _: True)
    def test_no_false_pass_on_zero_executed(self, _origin):
        result = unittest.TestResult()
        inventory = {
            **BOUNDARY_METADATA, "authorization": "HOLD", "accessDecision": "DENY",
            "declaredTestMethodsBySuite": {name: 1 for name in SUITES},
            "declaredTestIdsBySuite": {name: ["SYNTHETIC_ID"] for name in SUITES},
            "testSourceSha256BySuite": {name: hashlib.sha256((ROOT / f"{name}.py").read_bytes()).hexdigest() for name in SUITES},
            "criticalSourceSha256ByModule": {name: hashlib.sha256(
                (ROOT / f"{name}.py").read_bytes()).hexdigest()
                for name in CRITICAL_MODULES},
        }
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.defaultTestLoader.loadTestsFromName",
                       side_effect=lambda _: unittest.TestSuite([unittest.FunctionTestCase(lambda: None)])):
                with patch("pp_recovery_strict_ci_runner.loaded_test_ids", return_value=["SYNTHETIC_ID"]):
                    with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run", return_value=result):
                        with redirect_stdout(StringIO()):
                            self.assertEqual(1, run())


class SuiteMethodIntegrityV66Tests(unittest.TestCase):
    def test_original_suite_method_snapshot_is_valid(self):
        snapshot = snapshot_unittest_suite_methods()
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_unittest_suite_method_snapshot(snapshot))

    def test_suite_method_rebinding_is_rejected(self):
        snapshot = snapshot_unittest_suite_methods()
        original = unittest.TestSuite.run
        with patch.object(unittest.TestSuite, "run", lambda self, result, debug=False: result):
            self.assertFalse(verify_unittest_suite_method_snapshot(snapshot))
        self.assertIs(unittest.TestSuite.run, original)
        self.assertTrue(verify_unittest_suite_method_snapshot(snapshot))

    def test_suite_method_code_replacement_is_rejected(self):
        snapshot = snapshot_unittest_suite_methods()
        original_code = unittest.TestSuite.run.__code__
        def substitute(self, result, debug=False):
            return result
        try:
            unittest.TestSuite.run.__code__ = substitute.__code__
            self.assertFalse(verify_unittest_suite_method_snapshot(snapshot))
        finally:
            unittest.TestSuite.run.__code__ = original_code
        self.assertTrue(verify_unittest_suite_method_snapshot(snapshot))

    def test_suite_method_changed_during_execution_blocks_runner(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        original = unittest.TestSuite.run
        def mutate_and_return(_suite):
            unittest.TestSuite.run = lambda self, result, debug=False: result
            return unittest.TestResult()
        try:
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=mutate_and_return):
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("TEST_SUITE_METHODS_CHANGED_DURING_RUN", log.getvalue())
        finally:
            unittest.TestSuite.run = original


class SuiteInstanceMethodIntegrityV67Tests(unittest.TestCase):
    def test_unmodified_nested_suites_are_accepted(self):
        suite = unittest.TestSuite([unittest.TestSuite([])])
        self.assertTrue(verify_suite_instance_method_bindings(suite))
        self.assertTrue(verify_nested_suite_instance_bindings(suite))

    def test_suite_instance_method_override_is_denied(self):
        suite = unittest.TestSuite()
        suite.run = lambda result, debug=False: result
        self.assertFalse(verify_suite_instance_method_bindings(suite))
        self.assertFalse(verify_nested_suite_instance_bindings(suite))

    def test_nested_suite_override_is_denied(self):
        inner = unittest.TestSuite([])
        outer = unittest.TestSuite([inner])
        inner.countTestCases = lambda: 0
        self.assertFalse(verify_nested_suite_instance_bindings(outer))

    def test_suite_instance_shadowed_during_execution_is_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        def shadow_combined(suite):
            suite.run = lambda result, debug=False: result
            return unittest.TestResult()
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                       side_effect=shadow_combined):
                with redirect_stdout(StringIO()) as log:
                    self.assertEqual(1, run())
                self.assertIn("TEST_SUITE_INSTANCE_CHANGED_DURING_RUN", log.getvalue())


class NestedSuiteRetentionV68Tests(unittest.TestCase):
    def test_nested_suite_snapshot_is_stable_after_consumption(self):
        inner = unittest.TestSuite([])
        outer = unittest.TestSuite([inner])
        snapshot = snapshot_nested_suite_instances(outer)
        self.assertIsNotNone(snapshot)
        self.assertEqual(2, len(snapshot))
        inner._tests = None  # unittest clears consumed suite contents
        self.assertTrue(verify_nested_suite_instance_snapshot(snapshot))

    def test_nested_instance_shadowing_after_snapshot_is_denied(self):
        inner = unittest.TestSuite([])
        snapshot = snapshot_nested_suite_instances(unittest.TestSuite([inner]))
        self.assertIsNotNone(snapshot)
        inner.run = lambda result, debug=False: result
        self.assertFalse(verify_nested_suite_instance_snapshot(snapshot))

    def test_repeated_or_cyclic_suite_reference_is_denied(self):
        inner = unittest.TestSuite([])
        self.assertIsNone(snapshot_nested_suite_instances(unittest.TestSuite([inner, inner])))
        cyclic = unittest.TestSuite([])
        cyclic.addTest(cyclic)
        self.assertIsNone(snapshot_nested_suite_instances(cyclic))

    def test_nested_instance_shadowing_during_runner_is_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        def shadow_nested(suite):
            nested = next(iter(suite))
            nested.run = lambda result, debug=False: result
            return unittest.TestResult()
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                       side_effect=shadow_nested):
                with redirect_stdout(StringIO()) as log:
                    self.assertEqual(1, run())
                self.assertIn("NESTED_SUITE_INSTANCE_CHANGED_DURING_RUN", log.getvalue())


class IterativeSuiteStructureV69Tests(unittest.TestCase):
    def test_cycle_fails_closed_in_early_preflight(self):
        cyclic = unittest.TestSuite([])
        cyclic.addTest(cyclic)
        self.assertFalse(verify_nested_suite_instance_bindings(cyclic))

    def test_repeated_nested_reference_fails_closed_in_early_preflight(self):
        inner = unittest.TestSuite([])
        outer = unittest.TestSuite([inner, inner])
        self.assertFalse(verify_nested_suite_instance_bindings(outer))

    def test_nonstandard_suite_test_container_is_rejected(self):
        for replacement in ((), iter(()), None, {"unexpected": "item"}):
            with self.subTest(container=type(replacement).__name__):
                suite = unittest.TestSuite([])
                suite._tests = replacement
                self.assertFalse(verify_nested_suite_instance_bindings(suite))

    def test_normal_suite_nesting_and_empty_list_are_allowed(self):
        inner = unittest.TestSuite([])
        outer = unittest.TestSuite([inner])
        self.assertTrue(verify_nested_suite_instance_bindings(outer))
        self.assertIsNotNone(snapshot_nested_suite_instances(outer))


class TestCaseDispatchIntegrityV70Tests(unittest.TestCase):
    def test_standard_case_dispatch_is_accepted(self):
        class Sample(unittest.TestCase):
            def test_example(self):
                pass
        case = Sample("test_example")
        snapshot = snapshot_unittest_case_dispatch()
        self.assertTrue(verify_loaded_test_case_dispatch([case], snapshot))

    def test_instance_dispatch_shadow_is_denied(self):
        class Sample(unittest.TestCase):
            def test_example(self):
                pass
        case = Sample("test_example")
        snapshot = snapshot_unittest_case_dispatch()
        case.run = lambda result=None: None
        self.assertFalse(verify_loaded_test_case_dispatch([case], snapshot))

    def test_function_testcase_is_rejected_as_nonstandard_dispatch(self):
        case = unittest.FunctionTestCase(lambda: None)
        snapshot = snapshot_unittest_case_dispatch()
        self.assertIsNotNone(snapshot)
        self.assertFalse(verify_loaded_test_case_dispatch([case], snapshot))

    def test_subclass_dispatch_override_is_denied(self):
        class Sample(unittest.TestCase):
            def test_example(self):
                pass
            def id(self):
                return "forged"
        snapshot = snapshot_unittest_case_dispatch()
        self.assertFalse(verify_loaded_test_case_dispatch([Sample("test_example")], snapshot))

    def test_core_dispatch_rebinding_and_code_change_are_denied(self):
        snapshot = snapshot_unittest_case_dispatch()
        original = unittest.TestCase.run
        with patch.object(unittest.TestCase, "run", lambda self, result=None: result):
            self.assertFalse(verify_unittest_case_dispatch_snapshot(snapshot))
        original_code = original.__code__
        def replacement(self, result=None):
            return result
        try:
            original.__code__ = replacement.__code__
            self.assertFalse(verify_unittest_case_dispatch_snapshot(snapshot))
        finally:
            original.__code__ = original_code
        self.assertTrue(verify_unittest_case_dispatch_snapshot(snapshot))

    def test_dispatch_mutation_during_runner_is_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        original = unittest.TestCase.run
        def mutate(_suite):
            unittest.TestCase.run = lambda self, result=None: result
            return unittest.TestResult()
        try:
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=mutate):
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("TEST_CASE_DISPATCH_CHANGED_DURING_RUN", log.getvalue())
        finally:
            unittest.TestCase.run = original


class ResultCallbackIntegrityV71Tests(unittest.TestCase):
    def test_original_callback_snapshot_is_valid(self):
        snapshot = snapshot_tracking_result_callbacks()
        self.assertIsNotNone(snapshot)
        self.assertEqual(9, len(snapshot))
        self.assertTrue(verify_tracking_result_callback_snapshot(snapshot))

    def test_callback_rebinding_is_denied(self):
        snapshot = snapshot_tracking_result_callbacks()
        with patch.object(TrackingTextTestResult, "addSuccess", lambda self, test: None):
            self.assertFalse(verify_tracking_result_callback_snapshot(snapshot))
        self.assertTrue(verify_tracking_result_callback_snapshot(snapshot))

    def test_callback_code_object_replacement_is_denied(self):
        snapshot = snapshot_tracking_result_callbacks()
        original = TrackingTextTestResult.startTest.__code__
        class CompatibleSubstitute(TrackingTextTestResult):
            def startTest(self, test):
                return super().startTest(test)
        # Both methods have the one __class__ closure cell required by
        # super(); Python therefore permits swapping their code objects.
        self.assertEqual(
            len(TrackingTextTestResult.startTest.__code__.co_freevars),
            len(CompatibleSubstitute.startTest.__code__.co_freevars),
        )
        try:
            TrackingTextTestResult.startTest.__code__ = CompatibleSubstitute.startTest.__code__
            self.assertFalse(verify_tracking_result_callback_snapshot(snapshot))
        finally:
            TrackingTextTestResult.startTest.__code__ = original
        self.assertTrue(verify_tracking_result_callback_snapshot(snapshot))

    def test_callback_mutation_during_runner_is_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        original = TrackingTextTestResult.addSuccess
        def mutate(_suite):
            TrackingTextTestResult.addSuccess = lambda self, test: None
            return unittest.TestResult()
        try:
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=mutate):
                    with redirect_stdout(StringIO()) as log:
                        self.assertEqual(1, run())
                    self.assertIn("RESULT_CALLBACKS_CHANGED_DURING_RUN", log.getvalue())
        finally:
            TrackingTextTestResult.addSuccess = original


class ResultInstanceIntegrityV72Tests(unittest.TestCase):
    def make_result(self):
        return TrackingTextTestResult(StringIO(), True, 1)

    def test_unmodified_result_instance_is_accepted(self):
        snapshot = snapshot_tracking_result_callbacks()
        self.assertTrue(verify_tracking_result_instance_bindings(
            self.make_result(), snapshot))

    def test_instance_success_callback_shadow_is_rejected(self):
        result = self.make_result()
        snapshot = snapshot_tracking_result_callbacks()
        result.addSuccess = lambda test: None
        self.assertFalse(verify_tracking_result_instance_bindings(result, snapshot))

    def test_instance_start_and_stop_callback_shadows_are_rejected(self):
        snapshot = snapshot_tracking_result_callbacks()
        for name in ("startTest", "stopTest"):
            with self.subTest(name=name):
                result = self.make_result()
                setattr(result, name, lambda test: None)
                self.assertFalse(verify_tracking_result_instance_bindings(result, snapshot))

    def test_untrusted_result_subclass_is_rejected(self):
        class Substitute(TrackingTextTestResult):
            pass
        snapshot = snapshot_tracking_result_callbacks()
        self.assertFalse(verify_tracking_result_instance_bindings(
            Substitute(StringIO(), True, 1), snapshot))


class ResultVerdictMethodIntegrityV73Tests(unittest.TestCase):
    def make_result(self):
        return TrackingTextTestResult(StringIO(), True, 1)

    def test_standard_result_verdict_binding_is_accepted(self):
        snapshot = snapshot_result_verdict_method()
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_result_verdict_method(self.make_result(), snapshot))

    def test_instance_verdict_shadow_is_denied(self):
        result = self.make_result()
        snapshot = snapshot_result_verdict_method()
        result.wasSuccessful = lambda: True
        self.assertFalse(verify_result_verdict_method(result, snapshot))

    def test_base_result_verdict_rebinding_is_denied(self):
        result = self.make_result()
        snapshot = snapshot_result_verdict_method()
        with patch.object(unittest.TestResult, "wasSuccessful", lambda self: True):
            self.assertFalse(verify_result_verdict_method(result, snapshot))
        self.assertTrue(verify_result_verdict_method(result, snapshot))

    def test_base_result_verdict_code_replacement_is_denied(self):
        result = self.make_result()
        snapshot = snapshot_result_verdict_method()
        original = unittest.TestResult.wasSuccessful.__code__
        def replacement(self):
            return True
        try:
            unittest.TestResult.wasSuccessful.__code__ = replacement.__code__
            self.assertFalse(verify_result_verdict_method(result, snapshot))
        finally:
            unittest.TestResult.wasSuccessful.__code__ = original
        self.assertTrue(verify_result_verdict_method(result, snapshot))


class TestRunnerConfigurationIntegrityV74Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_standard_runner_configuration_is_accepted(self):
        self.assertTrue(verify_text_test_runner_configuration(self.make_runner()))

    def test_alternate_result_collector_is_denied(self):
        runner = self.make_runner()
        runner.resultclass = unittest.TextTestResult
        self.assertFalse(verify_text_test_runner_configuration(runner))

    def test_unsafe_runner_execution_flags_are_denied(self):
        for name, value in (("verbosity", 1), ("failfast", True),
                            ("buffer", True), ("tb_locals", True)):
            with self.subTest(name=name):
                runner = self.make_runner()
                setattr(runner, name, value)
                self.assertFalse(verify_text_test_runner_configuration(runner))

    def test_subclass_runner_is_denied(self):
        class UnreviewedRunner(unittest.TextTestRunner):
            pass
        runner = UnreviewedRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)
        self.assertFalse(verify_text_test_runner_configuration(runner))

    def test_runner_resultclass_mutated_during_execution_is_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        def alter_runner(runner_self, suite):
            runner_self.resultclass = unittest.TextTestResult
            return unittest.TestResult()
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                       autospec=True, side_effect=alter_runner):
                with redirect_stdout(StringIO()) as output:
                    self.assertEqual(1, run())
                self.assertIn("TEST_RUNNER_CONFIGURATION_CHANGED", output.getvalue())


class RunnerInstanceMethodIntegrityV75Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_standard_runner_instance_is_accepted(self):
        self.assertTrue(verify_runner_instance_method_bindings(self.make_runner()))

    def test_instance_run_method_shadow_is_denied(self):
        runner = self.make_runner()
        runner.run = lambda suite: unittest.TestResult()
        self.assertFalse(verify_runner_instance_method_bindings(runner))

    def test_instance_result_factory_shadow_is_denied(self):
        runner = self.make_runner()
        runner._makeResult = lambda: unittest.TestResult()
        self.assertFalse(verify_runner_instance_method_bindings(runner))

    def test_runner_method_shadow_during_execution_is_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        def alter_runner(runner_self, suite):
            runner_self._makeResult = lambda: unittest.TestResult()
            return unittest.TestResult()
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                       autospec=True, side_effect=alter_runner):
                with redirect_stdout(StringIO()) as output:
                    self.assertEqual(1, run())
                self.assertIn("TEST_RUNNER_INSTANCE_METHOD_CHANGED", output.getvalue())


class RunnerResultFactoryClassIntegrityV76Tests(unittest.TestCase):
    def test_standard_class_result_factory_is_accepted(self):
        snapshot = snapshot_runner_result_factory()
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_runner_result_factory_snapshot(snapshot))

    def test_class_factory_rebinding_is_denied(self):
        snapshot = snapshot_runner_result_factory()
        with patch.object(unittest.TextTestRunner, "_makeResult", lambda self: None):
            self.assertFalse(verify_runner_result_factory_snapshot(snapshot))
        self.assertTrue(verify_runner_result_factory_snapshot(snapshot))

    def test_class_factory_code_replacement_is_denied(self):
        snapshot = snapshot_runner_result_factory()
        original = unittest.TextTestRunner._makeResult.__code__
        def replacement(self):
            return None
        try:
            unittest.TextTestRunner._makeResult.__code__ = replacement.__code__
            self.assertFalse(verify_runner_result_factory_snapshot(snapshot))
        finally:
            unittest.TextTestRunner._makeResult.__code__ = original
        self.assertTrue(verify_runner_result_factory_snapshot(snapshot))

    def test_result_factory_mutation_during_runner_is_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        original = unittest.TextTestRunner._makeResult
        def mutate(_suite):
            unittest.TextTestRunner._makeResult = lambda self: unittest.TestResult()
            return unittest.TestResult()
        try:
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=mutate):
                    with redirect_stdout(StringIO()) as output:
                        self.assertEqual(1, run())
                    self.assertIn("RUNNER_RESULT_FACTORY_CHANGED_DURING_RUN", output.getvalue())
        finally:
            unittest.TextTestRunner._makeResult = original


class RunnerFactoryParameterIntegrityV77Tests(unittest.TestCase):
    def test_standard_factory_parameters_are_accepted(self):
        snapshot = snapshot_runner_result_factory()
        self.assertTrue(verify_runner_result_factory_execution_parameters(snapshot))

    def test_factory_positional_defaults_are_denied(self):
        snapshot = snapshot_runner_result_factory()
        fn = unittest.TextTestRunner._makeResult
        with patch.object(fn, "__defaults__", (None,)):
            self.assertTrue(verify_runner_result_factory_snapshot(snapshot))
            self.assertFalse(verify_runner_result_factory_execution_parameters(snapshot))

    def test_factory_keyword_defaults_are_denied(self):
        snapshot = snapshot_runner_result_factory()
        fn = unittest.TextTestRunner._makeResult
        with patch.object(fn, "__kwdefaults__", {"resultclass": None}):
            self.assertFalse(verify_runner_result_factory_execution_parameters(snapshot))

    def test_factory_metadata_is_denied(self):
        snapshot = snapshot_runner_result_factory()
        fn = unittest.TextTestRunner._makeResult
        fn.__dict__["untrusted"] = True
        try:
            self.assertFalse(verify_runner_result_factory_execution_parameters(snapshot))
        finally:
            fn.__dict__.pop("untrusted", None)
        self.assertTrue(verify_runner_result_factory_execution_parameters(snapshot))

    def test_factory_default_mutation_during_runner_is_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        fn = unittest.TextTestRunner._makeResult
        original = fn.__defaults__
        def mutate(_suite):
            fn.__defaults__ = (None,)
            return unittest.TestResult()
        try:
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=mutate):
                    with redirect_stdout(StringIO()) as output:
                        self.assertEqual(1, run())
                    self.assertIn("RUNNER_RESULT_FACTORY_PARAMETERS_CHANGED", output.getvalue())
        finally:
            fn.__defaults__ = original


class ResultFactoryOutputContractV78Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_normal_result_factory_output_is_accepted(self):
        runner = self.make_runner()
        snapshot = snapshot_tracking_result_callbacks()
        self.assertTrue(verify_runner_result_factory_output(runner, snapshot))

    def test_untracked_result_factory_output_is_rejected(self):
        runner = self.make_runner()
        snapshot = snapshot_tracking_result_callbacks()
        with patch.object(unittest.TextTestRunner, "_makeResult",
                          lambda self: unittest.TestResult()):
            self.assertFalse(verify_runner_result_factory_output(runner, snapshot))

    def test_factory_probe_rejects_nonempty_evidence(self):
        runner = self.make_runner()
        snapshot = snapshot_tracking_result_callbacks()
        original = unittest.TextTestRunner._makeResult
        def poisoned(self):
            result = original(self)
            result.test_event_trace.append(("success", "forged"))
            return result
        with patch.object(unittest.TextTestRunner, "_makeResult", poisoned):
            self.assertFalse(verify_runner_result_factory_output(runner, snapshot))

    def test_factory_probe_rejects_nonlist_evidence(self):
        runner = self.make_runner()
        snapshot = snapshot_tracking_result_callbacks()
        original = unittest.TextTestRunner._makeResult
        def poisoned(self):
            result = original(self)
            result.started_test_ids = ()
            return result
        with patch.object(unittest.TextTestRunner, "_makeResult", poisoned):
            self.assertFalse(verify_runner_result_factory_output(runner, snapshot))

    def test_factory_output_poisoning_blocks_ci_runner(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch.object(unittest.TextTestRunner, "_makeResult",
                              lambda self: unittest.TestResult()):
                with redirect_stdout(StringIO()) as output:
                    self.assertEqual(1, run())
                self.assertIn("RUNNER_RESULT_FACTORY_OUTPUT_INVALID", output.getvalue())


class ResultFactoryStandardStateV79Tests(unittest.TestCase):
    def make_result(self):
        return TrackingTextTestResult(StringIO(), True, 2)

    def test_standard_result_starts_clean(self):
        self.assertTrue(verify_result_initial_standard_state(self.make_result()))

    def test_prepopulated_unittest_journals_are_denied(self):
        for name in ("errors", "failures", "skipped",
                     "expectedFailures", "unexpectedSuccesses"):
            with self.subTest(name=name):
                result = self.make_result()
                getattr(result, name).append(("forged", "entry"))
                self.assertFalse(verify_result_initial_standard_state(result))

    def test_retyped_unittest_journals_are_denied(self):
        for name in ("errors", "failures", "skipped",
                     "expectedFailures", "unexpectedSuccesses"):
            with self.subTest(name=name):
                result = self.make_result()
                setattr(result, name, ())
                self.assertFalse(verify_result_initial_standard_state(result))

    def test_stop_and_execution_flags_are_denied(self):
        for name in ("shouldStop", "failfast", "buffer", "tb_locals"):
            with self.subTest(name=name):
                result = self.make_result()
                setattr(result, name, True)
                self.assertFalse(verify_result_initial_standard_state(result))

    def test_pre_stopped_factory_output_blocks_strict_runner(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        def poisoned(self):
            result = self.resultclass(self.stream, self.descriptions, self.verbosity)
            result.shouldStop = True
            return result
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch.object(unittest.TextTestRunner, "_makeResult", poisoned):
                with redirect_stdout(StringIO()) as output:
                    self.assertEqual(1, run())
                self.assertIn("RUNNER_RESULT_FACTORY_OUTPUT_INVALID", output.getvalue())


class DualResultFactoryProbeV80Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_two_independent_clean_factory_results_are_accepted(self):
        runner = self.make_runner()
        snapshot = snapshot_tracking_result_callbacks()
        self.assertTrue(verify_runner_result_factory_output(runner, snapshot))

    def test_factory_reusing_same_collector_is_rejected(self):
        runner = self.make_runner()
        snapshot = snapshot_tracking_result_callbacks()
        shared = runner._makeResult()
        with patch.object(unittest.TextTestRunner, "_makeResult",
                          lambda self: shared):
            self.assertFalse(verify_runner_result_factory_output(runner, snapshot))

    def test_factory_second_result_prepopulated_is_rejected(self):
        runner = self.make_runner()
        snapshot = snapshot_tracking_result_callbacks()
        original = unittest.TextTestRunner._makeResult
        calls = [0]
        def alternate(self):
            calls[0] += 1
            result = original(self)
            if calls[0] == 2:
                result.test_event_trace.append(("success", "forged"))
            return result
        with patch.object(unittest.TextTestRunner, "_makeResult", alternate):
            self.assertFalse(verify_runner_result_factory_output(runner, snapshot))
        self.assertEqual(2, calls[0])

    def test_factory_second_result_wrong_class_is_rejected(self):
        runner = self.make_runner()
        snapshot = snapshot_tracking_result_callbacks()
        original = unittest.TextTestRunner._makeResult
        calls = [0]
        def alternate(self):
            calls[0] += 1
            return (original(self) if calls[0] == 1
                    else unittest.TestResult())
        with patch.object(unittest.TextTestRunner, "_makeResult", alternate):
            self.assertFalse(verify_runner_result_factory_output(runner, snapshot))
        self.assertEqual(2, calls[0])

    def test_reused_factory_result_blocks_strict_runner(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        shared = self.make_runner()._makeResult()
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            # Isolate v80's output contract from v77's earlier class-level
            # function parameter guard in this deliberately mocked scenario.
            with patch("pp_recovery_strict_ci_runner.verify_runner_result_factory_execution_parameters",
                       return_value=True):
                with patch.object(unittest.TextTestRunner, "_makeResult",
                                  lambda self: shared):
                    with redirect_stdout(StringIO()) as output:
                        self.assertEqual(1, run())
                    self.assertIn("RUNNER_RESULT_FACTORY_OUTPUT_INVALID", output.getvalue())


class ResultJournalIndependenceV81Tests(unittest.TestCase):
    def make_pair(self):
        return (TrackingTextTestResult(StringIO(), True, 2),
                TrackingTextTestResult(StringIO(), True, 2))

    def test_independent_journal_lists_are_accepted(self):
        first, second = self.make_pair()
        self.assertTrue(verify_result_probe_journal_independence(first, second))

    def test_shared_custom_journal_between_results_is_denied(self):
        first, second = self.make_pair()
        second.test_event_trace = first.test_event_trace
        self.assertFalse(verify_result_probe_journal_independence(first, second))

    def test_shared_standard_journal_between_results_is_denied(self):
        first, second = self.make_pair()
        second.errors = first.errors
        self.assertFalse(verify_result_probe_journal_independence(first, second))

    def test_alias_between_different_journals_within_result_is_denied(self):
        first, second = self.make_pair()
        first.stopped_test_ids = first.started_test_ids
        self.assertFalse(verify_result_probe_journal_independence(first, second))

    def test_factory_probe_denies_distinct_results_with_aliased_journals(self):
        runner = unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)
        snapshot = snapshot_tracking_result_callbacks()
        original = unittest.TextTestRunner._makeResult
        shared = []
        def aliased(self):
            result = original(self)
            result.test_event_trace = shared
            return result
        with patch.object(unittest.TextTestRunner, "_makeResult", aliased):
            self.assertFalse(verify_runner_result_factory_output(runner, snapshot))


class ExecutedResultJournalSeparationV82Tests(unittest.TestCase):
    def make_result(self):
        return TrackingTextTestResult(StringIO(), True, 2)

    def test_independent_execution_journals_are_accepted(self):
        result = self.make_result()
        result.started_test_ids.append("sample.test")
        result.test_outcome_events.append(("success", "sample.test"))
        self.assertTrue(verify_executed_result_journal_separation(result))

    def test_alias_between_executed_custom_journals_is_denied(self):
        result = self.make_result()
        result.stopped_test_ids = result.started_test_ids
        self.assertFalse(verify_executed_result_journal_separation(result))

    def test_alias_between_standard_and_custom_journals_is_denied(self):
        result = self.make_result()
        result.errors = result.test_event_trace
        self.assertFalse(verify_executed_result_journal_separation(result))

    def test_nonlist_executed_journal_is_denied(self):
        result = self.make_result()
        result.test_lifecycle_events = ()
        self.assertFalse(verify_executed_result_journal_separation(result))

    def test_untracked_executed_result_type_is_denied(self):
        self.assertFalse(verify_executed_result_journal_separation(unittest.TestResult()))


class BaseResultCallbackIntegrityV83Tests(unittest.TestCase):
    def test_base_result_callback_snapshot_is_accepted(self):
        snapshot = snapshot_base_result_callbacks()
        self.assertIsNotNone(snapshot)
        self.assertEqual(8, len(snapshot))
        self.assertTrue(verify_base_result_callback_snapshot(snapshot))

    def test_base_result_callback_rebinding_is_rejected(self):
        snapshot = snapshot_base_result_callbacks()
        with patch.object(unittest.TestResult, "startTest", lambda self, test: None):
            self.assertFalse(verify_base_result_callback_snapshot(snapshot))
        self.assertTrue(verify_base_result_callback_snapshot(snapshot))

    def test_base_result_callback_code_swap_is_rejected(self):
        snapshot = snapshot_base_result_callbacks()
        original = unittest.TestResult.addSuccess.__code__
        def replacement(self, test):
            return None
        try:
            unittest.TestResult.addSuccess.__code__ = replacement.__code__
            self.assertFalse(verify_base_result_callback_snapshot(snapshot))
        finally:
            unittest.TestResult.addSuccess.__code__ = original
        self.assertTrue(verify_base_result_callback_snapshot(snapshot))

    def test_base_result_callback_mutation_during_run_is_rejected(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        original = unittest.TestResult.startTest
        def mutate(_suite):
            unittest.TestResult.startTest = lambda self, test: None
            return unittest.TestResult()
        try:
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=mutate):
                    with redirect_stdout(StringIO()) as output:
                        self.assertEqual(1, run())
                    self.assertIn("BASE_RESULT_CALLBACKS_CHANGED_DURING_RUN",
                                  output.getvalue())
        finally:
            unittest.TestResult.startTest = original


class ExtendedBaseResultOutcomeIntegrityV84Tests(unittest.TestCase):
    def test_base_outcome_snapshot_includes_expected_and_unexpected(self):
        snapshot = snapshot_base_result_callbacks()
        self.assertIsNotNone(snapshot)
        self.assertIn("addExpectedFailure", snapshot)
        self.assertIn("addUnexpectedSuccess", snapshot)
        self.assertTrue(verify_base_result_callback_snapshot(snapshot))

    def test_expected_failure_callback_rebinding_is_rejected(self):
        snapshot = snapshot_base_result_callbacks()
        with patch.object(unittest.TestResult, "addExpectedFailure",
                          lambda self, test, err: None):
            self.assertFalse(verify_base_result_callback_snapshot(snapshot))
        self.assertTrue(verify_base_result_callback_snapshot(snapshot))

    def test_unexpected_success_callback_code_mutation_is_rejected(self):
        snapshot = snapshot_base_result_callbacks()
        fn = unittest.TestResult.addUnexpectedSuccess
        original = fn.__code__
        class CompatibleReplacement(unittest.TestResult):
            def addUnexpectedSuccess(self, test):
                return super().addUnexpectedSuccess(test)
        try:
            # Both functions carry the __class__ closure required by super().
            fn.__code__ = CompatibleReplacement.addUnexpectedSuccess.__code__
            self.assertFalse(verify_base_result_callback_snapshot(snapshot))
        finally:
            fn.__code__ = original
        self.assertTrue(verify_base_result_callback_snapshot(snapshot))

    def test_unexpected_success_callback_mutation_during_run_fails_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        original = unittest.TestResult.addUnexpectedSuccess
        def mutate(_suite):
            unittest.TestResult.addUnexpectedSuccess = lambda self, test: None
            return unittest.TestResult()
        try:
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=mutate):
                    with redirect_stdout(StringIO()) as output:
                        self.assertEqual(1, run())
                    self.assertIn("BASE_RESULT_CALLBACKS_CHANGED_DURING_RUN",
                                  output.getvalue())
        finally:
            unittest.TestResult.addUnexpectedSuccess = original


class TextResultCallbackDispatchV85Tests(unittest.TestCase):
    def test_text_result_callback_dispatch_is_accepted(self):
        snapshot = snapshot_text_result_callbacks()
        self.assertIsNotNone(snapshot)
        self.assertEqual(8, len(snapshot))
        self.assertTrue(verify_text_result_callback_snapshot(snapshot))

    def test_text_result_method_rebinding_is_rejected(self):
        snapshot = snapshot_text_result_callbacks()
        with patch.object(unittest.TextTestResult, "addSuccess",
                          lambda self, test: None):
            self.assertFalse(verify_text_result_callback_snapshot(snapshot))
        self.assertTrue(verify_text_result_callback_snapshot(snapshot))

    def test_text_result_method_code_swap_is_rejected(self):
        snapshot = snapshot_text_result_callbacks()
        fn = unittest.TextTestResult.addSuccess
        original = fn.__code__
        class CompatibleReplacement(unittest.TextTestResult):
            def addSuccess(self, test):
                return super().addSuccess(test)
        self.assertEqual(len(original.co_freevars),
                         len(CompatibleReplacement.addSuccess.__code__.co_freevars))
        try:
            fn.__code__ = CompatibleReplacement.addSuccess.__code__
            self.assertFalse(verify_text_result_callback_snapshot(snapshot))
        finally:
            fn.__code__ = original
        self.assertTrue(verify_text_result_callback_snapshot(snapshot))

    def test_text_result_mutation_during_run_is_rejected(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        original = unittest.TextTestResult.addSuccess
        def mutate(_suite):
            unittest.TextTestResult.addSuccess = lambda self, test: None
            return unittest.TestResult()
        try:
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=mutate):
                    with redirect_stdout(StringIO()) as output:
                        self.assertEqual(1, run())
                    self.assertIn("TEXT_RESULT_CALLBACKS_CHANGED_DURING_RUN",
                                  output.getvalue())
        finally:
            unittest.TextTestResult.addSuccess = original


class TextResultCallbackParameterIntegrityV86Tests(unittest.TestCase):
    def test_standard_callback_parameters_are_accepted(self):
        snapshot = snapshot_text_result_callbacks()
        self.assertTrue(verify_text_result_callback_parameters(snapshot))

    def test_added_positional_defaults_are_denied(self):
        snapshot = snapshot_text_result_callbacks()
        fn = unittest.TextTestResult.addSuccess
        with patch.object(fn, "__defaults__", (None,)):
            self.assertTrue(verify_text_result_callback_snapshot(snapshot))
            self.assertFalse(verify_text_result_callback_parameters(snapshot))

    def test_added_keyword_defaults_are_denied(self):
        snapshot = snapshot_text_result_callbacks()
        fn = unittest.TextTestResult.addFailure
        with patch.object(fn, "__kwdefaults__", {"test": None}):
            self.assertFalse(verify_text_result_callback_parameters(snapshot))

    def test_added_function_metadata_is_denied(self):
        snapshot = snapshot_text_result_callbacks()
        fn = unittest.TextTestResult.addError
        fn.__dict__["untrusted"] = True
        try:
            self.assertFalse(verify_text_result_callback_parameters(snapshot))
        finally:
            fn.__dict__.pop("untrusted", None)
        self.assertTrue(verify_text_result_callback_parameters(snapshot))

    def test_default_mutation_during_run_fails_closed(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        fn = unittest.TextTestResult.addSuccess
        original = fn.__defaults__
        def mutate(_suite):
            fn.__defaults__ = (None,)
            return unittest.TestResult()
        try:
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=mutate):
                    with redirect_stdout(StringIO()) as output:
                        self.assertEqual(1, run())
                    self.assertIn("TEXT_RESULT_CALLBACK_PARAMETERS_CHANGED",
                                  output.getvalue())
        finally:
            fn.__defaults__ = original


class BaseResultCallbackParameterIntegrityV87Tests(unittest.TestCase):
    def test_base_callback_parameters_are_accepted(self):
        snapshot = snapshot_base_result_callbacks()
        self.assertTrue(verify_base_result_callback_parameters(snapshot))

    def test_base_callback_positional_defaults_are_denied(self):
        snapshot = snapshot_base_result_callbacks()
        fn = unittest.TestResult.addSuccess
        with patch.object(fn, "__defaults__", (None,)):
            self.assertTrue(verify_base_result_callback_snapshot(snapshot))
            self.assertFalse(verify_base_result_callback_parameters(snapshot))

    def test_base_callback_keyword_defaults_are_denied(self):
        snapshot = snapshot_base_result_callbacks()
        fn = unittest.TestResult.addFailure
        with patch.object(fn, "__kwdefaults__", {"test": None}):
            self.assertFalse(verify_base_result_callback_parameters(snapshot))

    def test_base_callback_function_metadata_is_denied(self):
        snapshot = snapshot_base_result_callbacks()
        fn = unittest.TestResult.addError
        fn.__dict__["untrusted"] = True
        try:
            self.assertFalse(verify_base_result_callback_parameters(snapshot))
        finally:
            fn.__dict__.pop("untrusted", None)
        self.assertTrue(verify_base_result_callback_parameters(snapshot))

    def test_base_callback_default_mutation_during_run_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        fn = unittest.TestResult.addSuccess
        original = fn.__defaults__
        def mutate(_suite):
            fn.__defaults__ = (None,)
            return unittest.TestResult()
        try:
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=mutate):
                    with redirect_stdout(StringIO()) as output:
                        self.assertEqual(1, run())
                    self.assertIn("BASE_RESULT_CALLBACK_PARAMETERS_CHANGED",
                                  output.getvalue())
        finally:
            fn.__defaults__ = original


class BaseResultWrappedMetadataV88Tests(unittest.TestCase):
    def test_legitimate_unittest_wrapped_callbacks_are_accepted(self):
        snapshot = snapshot_base_result_callbacks()
        for name in ("addFailure", "addError", "addUnexpectedSuccess"):
            self.assertIn("__wrapped__", vars(unittest.TestResult.__dict__[name]))
            self.assertIsNotNone(snapshot[name][2])
        self.assertTrue(verify_base_result_callback_parameters(snapshot))

    def test_existing_wrapped_target_rebinding_is_denied(self):
        snapshot = snapshot_base_result_callbacks()
        fn = unittest.TestResult.addFailure
        original = fn.__wrapped__
        try:
            fn.__wrapped__ = unittest.TestResult.addSuccess
            self.assertFalse(verify_base_result_callback_parameters(snapshot))
        finally:
            fn.__wrapped__ = original

    def test_wrapped_original_code_mutation_is_denied(self):
        snapshot = snapshot_base_result_callbacks()
        wrapped = unittest.TestResult.addError.__wrapped__
        original = wrapped.__code__
        def replacement(self, test, err):
            return None
        try:
            wrapped.__code__ = replacement.__code__
            self.assertFalse(verify_base_result_callback_parameters(snapshot))
        finally:
            wrapped.__code__ = original

    def test_additional_metadata_on_wrapped_callback_is_denied(self):
        snapshot = snapshot_base_result_callbacks()
        fn = unittest.TestResult.addError
        fn.__dict__["untrusted"] = object()
        try:
            self.assertFalse(verify_base_result_callback_parameters(snapshot))
        finally:
            fn.__dict__.pop("untrusted", None)
        self.assertTrue(verify_base_result_callback_parameters(snapshot))


class WrappedOriginalParameterIntegrityV89Tests(unittest.TestCase):
    def test_unmodified_wrapped_original_parameters_are_accepted(self):
        snapshot = snapshot_base_result_callbacks()
        self.assertTrue(verify_base_result_callback_parameters(snapshot))

    def test_wrapped_original_positional_default_is_rejected(self):
        snapshot = snapshot_base_result_callbacks()
        fn = unittest.TestResult.addFailure.__wrapped__
        with patch.object(fn, "__defaults__", (None,)):
            self.assertTrue(verify_base_result_callback_snapshot(snapshot))
            self.assertFalse(verify_base_result_callback_parameters(snapshot))

    def test_wrapped_original_keyword_default_is_rejected(self):
        snapshot = snapshot_base_result_callbacks()
        fn = unittest.TestResult.addError.__wrapped__
        with patch.object(fn, "__kwdefaults__", {"test": None}):
            self.assertFalse(verify_base_result_callback_parameters(snapshot))

    def test_wrapped_original_dynamic_metadata_is_rejected(self):
        snapshot = snapshot_base_result_callbacks()
        fn = unittest.TestResult.addUnexpectedSuccess.__wrapped__
        fn.__dict__["untrusted"] = True
        try:
            self.assertFalse(verify_base_result_callback_parameters(snapshot))
        finally:
            fn.__dict__.pop("untrusted", None)
        self.assertTrue(verify_base_result_callback_parameters(snapshot))

    def test_wrapped_original_default_mutation_during_run_is_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        fn = unittest.TestResult.addFailure.__wrapped__
        original = fn.__defaults__
        def mutate(_suite):
            fn.__defaults__ = (None,)
            return unittest.TestResult()
        try:
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=mutate):
                    with redirect_stdout(StringIO()) as output:
                        self.assertEqual(1, run())
                    self.assertIn("BASE_RESULT_CALLBACK_PARAMETERS_CHANGED",
                                  output.getvalue())
        finally:
            fn.__defaults__ = original


class ResultRunLifecycleIntegrityV90Tests(unittest.TestCase):
    def test_unmodified_run_lifecycle_is_accepted(self):
        snapshot = snapshot_result_run_lifecycle()
        self.assertEqual({"startTestRun", "stopTestRun", "stop"}, set(snapshot))
        self.assertTrue(verify_result_run_lifecycle(snapshot))

    def test_run_lifecycle_method_rebinding_is_rejected(self):
        snapshot = snapshot_result_run_lifecycle()
        with patch.object(unittest.TestResult, "stop", lambda self: None):
            self.assertFalse(verify_result_run_lifecycle(snapshot))
        self.assertTrue(verify_result_run_lifecycle(snapshot))

    def test_run_lifecycle_method_code_mutation_is_rejected(self):
        snapshot = snapshot_result_run_lifecycle()
        fn = unittest.TestResult.stopTestRun
        original = fn.__code__
        def replacement(self):
            return None
        try:
            fn.__code__ = replacement.__code__
            self.assertFalse(verify_result_run_lifecycle(snapshot))
        finally:
            fn.__code__ = original
        self.assertTrue(verify_result_run_lifecycle(snapshot))

    def test_run_lifecycle_default_mutation_is_rejected(self):
        snapshot = snapshot_result_run_lifecycle()
        fn = unittest.TestResult.startTestRun
        with patch.object(fn, "__defaults__", (None,)):
            self.assertFalse(verify_result_run_lifecycle(snapshot))

    def test_run_lifecycle_mutation_during_runner_is_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        original = unittest.TestResult.stopTestRun
        def mutate(_suite):
            unittest.TestResult.stopTestRun = lambda self: None
            return unittest.TestResult()
        try:
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=mutate):
                    with redirect_stdout(StringIO()) as output:
                        self.assertEqual(1, run())
                    self.assertIn("RESULT_RUN_LIFECYCLE_CHANGED", output.getvalue())
        finally:
            unittest.TestResult.stopTestRun = original


class ResultInstanceRunLifecycleV91Tests(unittest.TestCase):
    def make_result(self):
        return TrackingTextTestResult(StringIO(), True, 2)

    def test_unmodified_result_lifecycle_bindings_are_accepted(self):
        self.assertTrue(verify_result_instance_run_lifecycle(
            self.make_result(), snapshot_result_run_lifecycle()))

    def test_instance_start_run_override_is_rejected(self):
        result = self.make_result()
        result.startTestRun = lambda: None
        self.assertFalse(verify_result_instance_run_lifecycle(
            result, snapshot_result_run_lifecycle()))

    def test_instance_stop_run_override_is_rejected(self):
        result = self.make_result()
        result.stopTestRun = lambda: None
        self.assertFalse(verify_result_instance_run_lifecycle(
            result, snapshot_result_run_lifecycle()))

    def test_instance_stop_override_is_rejected(self):
        result = self.make_result()
        result.stop = lambda: None
        self.assertFalse(verify_result_instance_run_lifecycle(
            result, snapshot_result_run_lifecycle()))

    def test_intermediate_lifecycle_dispatch_override_is_rejected(self):
        result = self.make_result()
        snapshot = snapshot_result_run_lifecycle()
        with patch.object(unittest.TextTestResult, "stop", lambda self: None):
            self.assertFalse(verify_result_instance_run_lifecycle(result, snapshot))
        self.assertTrue(verify_result_instance_run_lifecycle(result, snapshot))


class VerdictExecutionParametersV92Tests(unittest.TestCase):
    def test_unmodified_success_verdict_parameters_are_accepted(self):
        snapshot = snapshot_result_verdict_method()
        self.assertTrue(verify_result_verdict_execution_parameters(snapshot))

    def test_success_verdict_positional_defaults_are_denied(self):
        snapshot = snapshot_result_verdict_method()
        fn = unittest.TestResult.wasSuccessful
        with patch.object(fn, "__defaults__", (None,)):
            self.assertFalse(verify_result_verdict_execution_parameters(snapshot))

    def test_success_verdict_keyword_defaults_are_denied(self):
        snapshot = snapshot_result_verdict_method()
        fn = unittest.TestResult.wasSuccessful
        with patch.object(fn, "__kwdefaults__", {"flag": False}):
            self.assertFalse(verify_result_verdict_execution_parameters(snapshot))

    def test_success_verdict_dynamic_metadata_is_denied(self):
        snapshot = snapshot_result_verdict_method()
        fn = unittest.TestResult.wasSuccessful
        fn.__dict__["untrusted"] = True
        try:
            self.assertFalse(verify_result_verdict_execution_parameters(snapshot))
        finally:
            fn.__dict__.pop("untrusted", None)
        self.assertTrue(verify_result_verdict_execution_parameters(snapshot))

    def test_preflight_refuses_modified_verdict_defaults(self):
        fn = unittest.TestResult.wasSuccessful
        with patch.object(fn, "__defaults__", (None,)):
            with redirect_stdout(StringIO()) as output:
                self.assertEqual(1, run())
            self.assertIn("RESULT_VERDICT_PARAMETERS_INVALID", output.getvalue())


class ExecutedVerdictConsistencyV93Tests(unittest.TestCase):
    def make_result(self):
        return TrackingTextTestResult(StringIO(), True, 2)

    def test_clean_result_has_consistent_true_verdict(self):
        result = self.make_result()
        self.assertTrue(verify_executed_result_verdict_consistency(
            result, snapshot_result_verdict_method()))

    def test_failure_journal_has_consistent_false_verdict(self):
        result = self.make_result()
        result.failures.append((object(), "synthetic failure"))
        self.assertTrue(verify_executed_result_verdict_consistency(
            result, snapshot_result_verdict_method()))

    def test_unexpected_success_has_consistent_false_verdict(self):
        result = self.make_result()
        result.unexpectedSuccesses.append(object())
        self.assertTrue(verify_executed_result_verdict_consistency(
            result, snapshot_result_verdict_method()))

    def test_non_list_standard_journal_is_rejected(self):
        result = self.make_result()
        result.errors = ()
        self.assertFalse(verify_executed_result_verdict_consistency(
            result, snapshot_result_verdict_method()))

    def test_runner_fails_closed_when_consistency_guard_denies(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.verify_factory_probe_verdict_execution",
                       return_value=True):
                with patch("pp_recovery_strict_ci_runner.verify_executed_result_verdict_consistency",
                           return_value=False):
                    with redirect_stdout(StringIO()) as output:
                        self.assertEqual(1, run())
                    self.assertIn("EXECUTED_RESULT_VERDICT_INCONSISTENT",
                                  output.getvalue())


class SubTestResultCallbackIntegrityV94Tests(unittest.TestCase):
    def test_unmodified_subtest_callback_is_accepted(self):
        snapshot = snapshot_subtest_result_callback()
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_subtest_result_callback(snapshot))

    def test_base_subtest_callback_rebinding_is_rejected(self):
        snapshot = snapshot_subtest_result_callback()
        with patch.object(unittest.TestResult, "addSubTest",
                          lambda self, test, subtest, err: None):
            self.assertFalse(verify_subtest_result_callback(snapshot))
        self.assertTrue(verify_subtest_result_callback(snapshot))

    def test_subtest_callback_code_change_is_rejected(self):
        snapshot = snapshot_subtest_result_callback()
        fn = unittest.TestResult.addSubTest
        original = fn.__code__
        def replacement(self, test, subtest, err):
            return None
        try:
            fn.__code__ = replacement.__code__
            self.assertFalse(verify_subtest_result_callback(snapshot))
        finally:
            fn.__code__ = original
        self.assertTrue(verify_subtest_result_callback(snapshot))

    def test_subtest_callback_defaults_are_rejected(self):
        snapshot = snapshot_subtest_result_callback()
        fn = unittest.TestResult.addSubTest
        with patch.object(fn, "__defaults__", (None,)):
            self.assertFalse(verify_subtest_result_callback(snapshot))

    def test_subtest_callback_changed_during_run_is_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        original = unittest.TestResult.addSubTest
        def mutate(_suite):
            unittest.TestResult.addSubTest = lambda self, test, subtest, err: None
            return unittest.TestResult()
        try:
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=mutate):
                    with redirect_stdout(StringIO()) as output:
                        self.assertEqual(1, run())
                    self.assertIn("SUBTEST_CALLBACK_CHANGED", output.getvalue())
        finally:
            unittest.TestResult.addSubTest = original


class SubTestIntermediateDispatchV95Tests(unittest.TestCase):
    def test_base_and_intermediate_subtest_callbacks_are_independently_pinned(self):
        snapshot = snapshot_subtest_result_callback()
        self.assertIsNot(snapshot[0], snapshot[2])
        self.assertTrue(verify_subtest_result_callback(snapshot))

    def test_intermediate_callback_rebinding_is_rejected(self):
        snapshot = snapshot_subtest_result_callback()
        with patch.object(unittest.TextTestResult, "addSubTest",
                          lambda self, test, subtest, err: None):
            self.assertFalse(verify_subtest_result_callback(snapshot))
        self.assertTrue(verify_subtest_result_callback(snapshot))

    def test_intermediate_callback_code_swap_is_rejected(self):
        snapshot = snapshot_subtest_result_callback()
        fn = unittest.TextTestResult.addSubTest
        original = fn.__code__
        class Replacement(unittest.TextTestResult):
            def addSubTest(self, test, subtest, err):
                return super().addSubTest(test, subtest, err)
        try:
            fn.__code__ = Replacement.addSubTest.__code__
            self.assertFalse(verify_subtest_result_callback(snapshot))
        finally:
            fn.__code__ = original
        self.assertTrue(verify_subtest_result_callback(snapshot))

    def test_intermediate_callback_defaults_are_rejected(self):
        snapshot = snapshot_subtest_result_callback()
        fn = unittest.TextTestResult.addSubTest
        with patch.object(fn, "__defaults__", (None,)):
            self.assertFalse(verify_subtest_result_callback(snapshot))

    def test_intermediate_callback_mutation_during_run_is_denied(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        original = unittest.TextTestResult.addSubTest
        def mutate(_suite):
            unittest.TextTestResult.addSubTest = lambda self, test, subtest, err: None
            return unittest.TestResult()
        try:
            with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                       return_value=inventory):
                with patch("pp_recovery_strict_ci_runner.unittest.TextTestRunner.run",
                           side_effect=mutate):
                    with redirect_stdout(StringIO()) as output:
                        self.assertEqual(1, run())
                    self.assertIn("SUBTEST_CALLBACK_CHANGED", output.getvalue())
        finally:
            unittest.TextTestResult.addSubTest = original


class ExecutedSubtestCallbackBindingV96Tests(unittest.TestCase):
    def make_result(self):
        return TrackingTextTestResult(StringIO(), True, 2)

    def test_clean_executed_subtest_binding_is_accepted(self):
        result = self.make_result()
        self.assertTrue(verify_executed_subtest_callback_binding(
            result, snapshot_subtest_result_callback()))

    def test_instance_subtest_override_is_rejected(self):
        result = self.make_result()
        result.addSubTest = lambda test, subtest, err: None
        self.assertFalse(verify_executed_subtest_callback_binding(
            result, snapshot_subtest_result_callback()))

    def test_foreign_instance_subtest_binding_is_rejected(self):
        result = self.make_result()
        other = self.make_result()
        result.addSubTest = other.addSubTest
        self.assertFalse(verify_executed_subtest_callback_binding(
            result, snapshot_subtest_result_callback()))

    def test_tracker_class_subtest_override_is_rejected(self):
        result = self.make_result()
        snapshot = snapshot_subtest_result_callback()
        with patch.object(TrackingTextTestResult, "addSubTest",
                          lambda self, test, subtest, err: None, create=True):
            self.assertFalse(verify_executed_subtest_callback_binding(result, snapshot))
        self.assertTrue(verify_executed_subtest_callback_binding(result, snapshot))

    def test_runner_fails_closed_when_executed_subtest_gate_denies(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.verify_factory_probe_subtest_bindings",
                       return_value=True):
                with patch("pp_recovery_strict_ci_runner.verify_executed_subtest_callback_binding",
                           return_value=False):
                    with redirect_stdout(StringIO()) as output:
                        self.assertEqual(1, run())
                    self.assertIn("EXECUTED_SUBTEST_CALLBACK_BINDING_INVALID",
                                  output.getvalue())


class FactoryProbeSubtestBindingsV97Tests(unittest.TestCase):
    def make_result(self):
        return TrackingTextTestResult(StringIO(), True, 2)

    def test_two_clean_factory_probe_subtest_bindings_are_accepted(self):
        self.assertTrue(verify_factory_probe_subtest_bindings(
            self.make_result(), self.make_result(), snapshot_subtest_result_callback()))

    def test_reused_probe_object_is_rejected(self):
        result = self.make_result()
        self.assertFalse(verify_factory_probe_subtest_bindings(
            result, result, snapshot_subtest_result_callback()))

    def test_first_probe_local_callback_shadow_is_rejected(self):
        first, second = self.make_result(), self.make_result()
        first.addSubTest = lambda test, subtest, err: None
        self.assertFalse(verify_factory_probe_subtest_bindings(
            first, second, snapshot_subtest_result_callback()))

    def test_second_probe_foreign_bound_callback_is_rejected(self):
        first, second = self.make_result(), self.make_result()
        second.addSubTest = first.addSubTest
        self.assertFalse(verify_factory_probe_subtest_bindings(
            first, second, snapshot_subtest_result_callback()))

    def test_strict_runner_rejects_bad_factory_probe_subtest_binding(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.verify_factory_probe_subtest_bindings",
                       return_value=False):
                with redirect_stdout(StringIO()) as output:
                    self.assertEqual(1, run())
                self.assertIn("RUNNER_RESULT_FACTORY_OUTPUT_INVALID", output.getvalue())


class AnchoredSubtestFactorySnapshotV98Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(verbosity=2, resultclass=TrackingTextTestResult)

    def test_explicit_preflight_snapshot_is_accepted(self):
        runner = self.make_runner()
        self.assertTrue(verify_runner_result_factory_output(
            runner, snapshot_tracking_result_callbacks(),
            snapshot_subtest_result_callback()))

    def test_stale_preflight_snapshot_rejects_rebound_intermediate_method(self):
        runner = self.make_runner()
        snapshot = snapshot_subtest_result_callback()
        with patch.object(unittest.TextTestResult, "addSubTest",
                          lambda self, test, subtest, err: None):
            self.assertFalse(verify_runner_result_factory_output(
                runner, snapshot_tracking_result_callbacks(), snapshot))

    def test_preflight_snapshot_rejects_bad_base_code(self):
        runner = self.make_runner()
        snapshot = snapshot_subtest_result_callback()
        fn = unittest.TestResult.addSubTest
        original = fn.__code__
        def replacement(self, test, subtest, err):
            return None
        try:
            fn.__code__ = replacement.__code__
            self.assertFalse(verify_runner_result_factory_output(
                runner, snapshot_tracking_result_callbacks(), snapshot))
        finally:
            fn.__code__ = original

    def test_invalid_preflight_snapshot_is_rejected(self):
        self.assertFalse(verify_runner_result_factory_output(
            self.make_runner(), snapshot_tracking_result_callbacks(),
            ("invalid",)))

    def test_strict_runner_passes_preflight_snapshot_to_factory_guard(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        seen = []
        original = verify_runner_result_factory_output
        def observe(runner, callbacks, subtests, lifecycle, verdict, base, text):
            seen.append(subtests)
            return original(runner, callbacks, subtests, lifecycle, verdict, base, text)
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.verify_runner_result_factory_output",
                       side_effect=observe):
                with redirect_stdout(StringIO()):
                    self.assertEqual(0, run())
        self.assertEqual(1, len(seen))
        self.assertEqual(4, len(seen[0]))


class FactoryProbeRunLifecycleBindingsV99Tests(unittest.TestCase):
    def make_result(self):
        return TrackingTextTestResult(StringIO(), True, 2)

    def test_two_clean_probe_lifecycle_bindings_are_accepted(self):
        self.assertTrue(verify_factory_probe_run_lifecycle_bindings(
            self.make_result(), self.make_result(), snapshot_result_run_lifecycle()))

    def test_reused_probe_result_is_rejected(self):
        result = self.make_result()
        self.assertFalse(verify_factory_probe_run_lifecycle_bindings(
            result, result, snapshot_result_run_lifecycle()))

    def test_first_probe_run_start_shadow_is_rejected(self):
        first, second = self.make_result(), self.make_result()
        first.startTestRun = lambda: None
        self.assertFalse(verify_factory_probe_run_lifecycle_bindings(
            first, second, snapshot_result_run_lifecycle()))

    def test_second_probe_foreign_stop_binding_is_rejected(self):
        first, second = self.make_result(), self.make_result()
        second.stop = first.stop
        self.assertFalse(verify_factory_probe_run_lifecycle_bindings(
            first, second, snapshot_result_run_lifecycle()))

    def test_factory_rejects_lifecycle_binding_poisoning_before_execution(self):
        runner = unittest.TextTestRunner(verbosity=2, resultclass=TrackingTextTestResult)
        with patch("pp_recovery_strict_ci_runner.verify_factory_probe_run_lifecycle_bindings",
                   return_value=False):
            self.assertFalse(verify_runner_result_factory_output(
                runner, snapshot_tracking_result_callbacks(),
                snapshot_subtest_result_callback()))


class AnchoredLifecycleFactorySnapshotV100Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(verbosity=2, resultclass=TrackingTextTestResult)

    def verify_with(self, snapshot):
        return verify_runner_result_factory_output(
            self.make_runner(), snapshot_tracking_result_callbacks(),
            snapshot_subtest_result_callback(), snapshot)

    def test_explicit_run_lifecycle_preflight_snapshot_is_accepted(self):
        self.assertTrue(self.verify_with(snapshot_result_run_lifecycle()))

    def test_preflight_snapshot_rejects_rebound_base_method(self):
        snapshot = snapshot_result_run_lifecycle()
        with patch.object(unittest.TestResult, "stop", lambda self: None):
            self.assertFalse(self.verify_with(snapshot))

    def test_preflight_snapshot_rejects_inplace_code_change(self):
        snapshot = snapshot_result_run_lifecycle()
        fn = unittest.TestResult.stopTestRun
        original = fn.__code__
        def replacement(self):
            return None
        try:
            fn.__code__ = replacement.__code__
            self.assertFalse(self.verify_with(snapshot))
        finally:
            fn.__code__ = original

    def test_malformed_lifecycle_snapshot_fails_closed(self):
        self.assertFalse(self.verify_with({"stop": ("invalid",)}))

    def test_strict_runner_reuses_original_lifecycle_preflight_snapshot(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        seen = []
        original = verify_runner_result_factory_output
        def observe(runner, callbacks, subtests, lifecycle, verdict, base, text):
            seen.append(lifecycle)
            return original(runner, callbacks, subtests, lifecycle, verdict, base, text)
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.verify_runner_result_factory_output",
                       side_effect=observe):
                with redirect_stdout(StringIO()):
                    self.assertEqual(0, run())
        self.assertEqual(1, len(seen))
        self.assertEqual({"startTestRun", "stopTestRun", "stop"}, set(seen[0]))


class AnchoredFactoryVerdictBindingV101Tests(unittest.TestCase):
    def make_result(self):
        return TrackingTextTestResult(StringIO(), True, 2)

    def test_two_clean_probe_verdict_bindings_are_accepted(self):
        self.assertTrue(verify_factory_probe_verdict_bindings(
            self.make_result(), self.make_result(), snapshot_result_verdict_method()))

    def test_reused_probe_result_is_rejected(self):
        result = self.make_result()
        self.assertFalse(verify_factory_probe_verdict_bindings(
            result, result, snapshot_result_verdict_method()))

    def test_first_probe_local_success_verdict_override_is_rejected(self):
        first, second = self.make_result(), self.make_result()
        first.wasSuccessful = lambda: True
        self.assertFalse(verify_factory_probe_verdict_bindings(
            first, second, snapshot_result_verdict_method()))

    def test_second_probe_foreign_bound_success_verdict_is_rejected(self):
        first, second = self.make_result(), self.make_result()
        second.wasSuccessful = first.wasSuccessful
        self.assertFalse(verify_factory_probe_verdict_bindings(
            first, second, snapshot_result_verdict_method()))

    def test_runner_supplies_original_success_verdict_snapshot_to_factory(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        seen = []
        original = verify_runner_result_factory_output
        def observe(runner, callbacks, subtests, lifecycle, verdict, base, text):
            seen.append(verdict)
            return original(runner, callbacks, subtests, lifecycle, verdict, base, text)
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.verify_runner_result_factory_output",
                       side_effect=observe):
                with redirect_stdout(StringIO()):
                    self.assertEqual(0, run())
        self.assertEqual(1, len(seen))
        self.assertIs(seen[0][0], unittest.TestResult.wasSuccessful)


class FactoryProbeVerdictExecutionV102Tests(unittest.TestCase):
    def make_result(self):
        return TrackingTextTestResult(StringIO(), True, 2)

    def test_two_clean_probe_verdict_executions_are_accepted(self):
        self.assertTrue(verify_factory_probe_verdict_execution(
            self.make_result(), self.make_result(), snapshot_result_verdict_method()))

    def test_reused_probe_is_rejected(self):
        result = self.make_result()
        self.assertFalse(verify_factory_probe_verdict_execution(
            result, result, snapshot_result_verdict_method()))

    def test_first_probe_with_error_journal_is_rejected(self):
        first, second = self.make_result(), self.make_result()
        first.errors.append((object(), "synthetic error"))
        self.assertFalse(verify_factory_probe_verdict_execution(
            first, second, snapshot_result_verdict_method()))

    def test_second_probe_with_unexpected_success_is_rejected(self):
        first, second = self.make_result(), self.make_result()
        second.unexpectedSuccesses.append(object())
        self.assertFalse(verify_factory_probe_verdict_execution(
            first, second, snapshot_result_verdict_method()))

    def test_factory_rejects_failed_probe_verdict_execution(self):
        runner = unittest.TextTestRunner(verbosity=2, resultclass=TrackingTextTestResult)
        with patch("pp_recovery_strict_ci_runner.verify_factory_probe_verdict_execution",
                   return_value=False):
            self.assertFalse(verify_runner_result_factory_output(
                runner, snapshot_tracking_result_callbacks(),
                snapshot_subtest_result_callback(), snapshot_result_run_lifecycle(),
                snapshot_result_verdict_method()))


class SingleInvocationFactoryVerdictV103Tests(unittest.TestCase):
    def make_result(self):
        return TrackingTextTestResult(StringIO(), True, 2)

    def test_two_clean_probes_invoke_consistency_once_each(self):
        first, second = self.make_result(), self.make_result()
        original = verify_executed_result_verdict_consistency
        observed = []
        def observe(result, snapshot):
            observed.append(result)
            return original(result, snapshot)
        with patch("pp_recovery_strict_ci_runner.verify_executed_result_verdict_consistency",
                   side_effect=observe):
            self.assertTrue(verify_factory_probe_verdict_execution(
                first, second, snapshot_result_verdict_method()))
        self.assertEqual([first, second], observed)

    def test_first_probe_with_failure_is_rejected_without_verdict_call(self):
        first, second = self.make_result(), self.make_result()
        first.failures.append((object(), "synthetic failure"))
        with patch("pp_recovery_strict_ci_runner.verify_executed_result_verdict_consistency") as check:
            self.assertFalse(verify_factory_probe_verdict_execution(
                first, second, snapshot_result_verdict_method()))
            check.assert_not_called()

    def test_second_probe_with_error_is_rejected_before_its_verdict_call(self):
        first, second = self.make_result(), self.make_result()
        second.errors.append((object(), "synthetic error"))
        original = verify_executed_result_verdict_consistency
        observed = []
        def observe(result, snapshot):
            observed.append(result)
            return original(result, snapshot)
        with patch("pp_recovery_strict_ci_runner.verify_executed_result_verdict_consistency",
                   side_effect=observe):
            self.assertFalse(verify_factory_probe_verdict_execution(
                first, second, snapshot_result_verdict_method()))
        self.assertEqual([], observed)  # v104 rejects any dirty probe at initial preflight

    def test_first_failed_verdict_short_circuits_second(self):
        first, second = self.make_result(), self.make_result()
        with patch("pp_recovery_strict_ci_runner.verify_executed_result_verdict_consistency",
                   return_value=False) as check:
            self.assertFalse(verify_factory_probe_verdict_execution(
                first, second, snapshot_result_verdict_method()))
            self.assertEqual(1, check.call_count)

    def test_dirty_standard_journal_created_during_verdict_is_denied(self):
        first, second = self.make_result(), self.make_result()
        def mutate(result, _snapshot):
            result.errors.append((object(), "modified during probe"))
            return True
        with patch("pp_recovery_strict_ci_runner.verify_executed_result_verdict_consistency",
                   side_effect=mutate):
            self.assertFalse(verify_factory_probe_verdict_execution(
                first, second, snapshot_result_verdict_method()))


class FactoryVerdictEvidenceImmutabilityV104Tests(unittest.TestCase):
    def make_results(self):
        return (TrackingTextTestResult(StringIO(), True, 2),
                TrackingTextTestResult(StringIO(), True, 2))

    def verify_with_mutation(self, mutate):
        first, second = self.make_results()
        original = verify_executed_result_verdict_consistency
        def observe(result, snapshot):
            verdict = original(result, snapshot)
            if result is first:
                mutate(result)
            return verdict
        with patch("pp_recovery_strict_ci_runner.verify_executed_result_verdict_consistency",
                   side_effect=observe):
            return verify_factory_probe_verdict_execution(
                first, second, snapshot_result_verdict_method())

    def test_clean_probes_preserve_all_evidence(self):
        first, second = self.make_results()
        self.assertTrue(verify_factory_probe_verdict_execution(
            first, second, snapshot_result_verdict_method()))

    def test_custom_audit_journal_append_during_verdict_is_denied(self):
        self.assertFalse(self.verify_with_mutation(
            lambda result: result.test_event_trace.append("injected")))

    def test_empty_standard_journal_replacement_is_denied(self):
        self.assertFalse(self.verify_with_mutation(
            lambda result: setattr(result, "skipped", [])))

    def test_standard_flag_mutation_during_verdict_is_denied(self):
        self.assertFalse(self.verify_with_mutation(
            lambda result: setattr(result, "shouldStop", True)))

    def test_test_count_mutation_during_verdict_is_denied(self):
        self.assertFalse(self.verify_with_mutation(
            lambda result: setattr(result, "testsRun", 1)))


class DualProbeCrossMutationV105Tests(unittest.TestCase):
    def make_results(self):
        return (TrackingTextTestResult(StringIO(), True, 2),
                TrackingTextTestResult(StringIO(), True, 2))

    def run_with_second_mutation(self, mutate):
        first, second = self.make_results()
        original = verify_executed_result_verdict_consistency
        observed = []
        def observe(result, snapshot):
            observed.append(result)
            verdict = original(result, snapshot)
            if result is second:
                mutate(first)
            return verdict
        with patch("pp_recovery_strict_ci_runner.verify_executed_result_verdict_consistency",
                   side_effect=observe):
            outcome = verify_factory_probe_verdict_execution(
                first, second, snapshot_result_verdict_method())
        self.assertEqual([first, second], observed)
        return outcome

    def test_clean_dual_verdict_preserves_both_probe_evidence(self):
        first, second = self.make_results()
        self.assertTrue(verify_factory_probe_verdict_execution(
            first, second, snapshot_result_verdict_method()))

    def test_second_verdict_replacing_first_empty_journal_is_denied(self):
        self.assertFalse(self.run_with_second_mutation(
            lambda first: setattr(first, "skipped", [])))

    def test_second_verdict_appending_first_custom_journal_is_denied(self):
        self.assertFalse(self.run_with_second_mutation(
            lambda first: first.test_event_trace.append("injected")))

    def test_second_verdict_changing_first_flag_is_denied(self):
        self.assertFalse(self.run_with_second_mutation(
            lambda first: setattr(first, "shouldStop", True)))

    def test_second_verdict_changing_first_test_count_is_denied(self):
        self.assertFalse(self.run_with_second_mutation(
            lambda first: setattr(first, "testsRun", 1)))


class DualProbeVerdictMethodContinuityV106Tests(unittest.TestCase):
    def make_results(self):
        return (TrackingTextTestResult(StringIO(), True, 2),
                TrackingTextTestResult(StringIO(), True, 2))

    def verify_with_mutation(self, mutate):
        first, second = self.make_results()
        original = verify_executed_result_verdict_consistency
        observed = []
        def observe(result, snapshot):
            observed.append(result)
            verdict = original(result, snapshot)
            mutate(result, first, second)
            return verdict
        with patch("pp_recovery_strict_ci_runner.verify_executed_result_verdict_consistency",
                   side_effect=observe):
            outcome = verify_factory_probe_verdict_execution(
                first, second, snapshot_result_verdict_method())
        return outcome, observed, first, second

    def test_clean_verdicts_keep_both_original_method_bindings(self):
        first, second = self.make_results()
        self.assertTrue(verify_factory_probe_verdict_execution(
            first, second, snapshot_result_verdict_method()))

    def test_first_verdict_cannot_shadow_its_own_method(self):
        outcome, observed, first, second = self.verify_with_mutation(
            lambda result, first, second: setattr(first, "wasSuccessful", lambda: True)
            if result is first else None)
        self.assertFalse(outcome)
        self.assertEqual([first], observed)

    def test_first_verdict_cannot_shadow_other_probe_method(self):
        outcome, observed, first, second = self.verify_with_mutation(
            lambda result, first, second: setattr(second, "wasSuccessful", lambda: True)
            if result is first else None)
        self.assertFalse(outcome)
        self.assertEqual([first], observed)

    def test_second_verdict_cannot_shadow_first_probe_method(self):
        outcome, observed, first, second = self.verify_with_mutation(
            lambda result, first, second: setattr(first, "wasSuccessful", lambda: True)
            if result is second else None)
        self.assertFalse(outcome)
        self.assertEqual([first, second], observed)

    def test_second_verdict_cannot_install_foreign_bound_method(self):
        outcome, observed, first, second = self.verify_with_mutation(
            lambda result, first, second: setattr(second, "wasSuccessful", first.wasSuccessful)
            if result is second else None)
        self.assertFalse(outcome)
        self.assertEqual([first, second], observed)


class DualProbeControlMethodContinuityV107Tests(unittest.TestCase):
    def make_results(self):
        return (TrackingTextTestResult(StringIO(), True, 2),
                TrackingTextTestResult(StringIO(), True, 2))

    def verify_with_mutation(self, mutate):
        first, second = self.make_results()
        original = verify_executed_result_verdict_consistency
        observed = []
        def observe(result, snapshot):
            observed.append(result)
            verdict = original(result, snapshot)
            mutate(result, first, second)
            return verdict
        with patch("pp_recovery_strict_ci_runner.verify_executed_result_verdict_consistency",
                   side_effect=observe):
            outcome = verify_factory_probe_verdict_execution(
                first, second, snapshot_result_verdict_method(),
                snapshot_subtest_result_callback(), snapshot_result_run_lifecycle())
        return outcome, observed, first, second

    def test_clean_dual_probes_preserve_all_control_bindings(self):
        first, second = self.make_results()
        self.assertTrue(verify_factory_probe_verdict_execution(
            first, second, snapshot_result_verdict_method(),
            snapshot_subtest_result_callback(), snapshot_result_run_lifecycle()))

    def test_first_verdict_cannot_shadow_own_subtest_callback(self):
        outcome, observed, first, second = self.verify_with_mutation(
            lambda result, first, second: setattr(first, "addSubTest", lambda *args: None)
            if result is first else None)
        self.assertFalse(outcome)
        self.assertEqual([first], observed)

    def test_first_verdict_cannot_shadow_other_stop_method(self):
        outcome, observed, first, second = self.verify_with_mutation(
            lambda result, first, second: setattr(second, "stop", lambda: None)
            if result is first else None)
        self.assertFalse(outcome)
        self.assertEqual([first], observed)

    def test_second_verdict_cannot_replace_first_start_method(self):
        outcome, observed, first, second = self.verify_with_mutation(
            lambda result, first, second: setattr(first, "startTestRun", lambda: None)
            if result is second else None)
        self.assertFalse(outcome)
        self.assertEqual([first, second], observed)

    def test_second_verdict_cannot_install_foreign_stop_run_binding(self):
        outcome, observed, first, second = self.verify_with_mutation(
            lambda result, first, second: setattr(second, "stopTestRun", first.stopTestRun)
            if result is second else None)
        self.assertFalse(outcome)
        self.assertEqual([first, second], observed)


class DualProbeTrackingCallbackContinuityV108Tests(unittest.TestCase):
    def make_results(self):
        return (TrackingTextTestResult(StringIO(), True, 2),
                TrackingTextTestResult(StringIO(), True, 2))

    def verify_with_mutation(self, mutate):
        first, second = self.make_results()
        original = verify_executed_result_verdict_consistency
        observed = []
        def observe(result, snapshot):
            observed.append(result)
            verdict = original(result, snapshot)
            mutate(result, first, second)
            return verdict
        with patch("pp_recovery_strict_ci_runner.verify_executed_result_verdict_consistency",
                   side_effect=observe):
            outcome = verify_factory_probe_verdict_execution(
                first, second, snapshot_result_verdict_method(),
                snapshot_subtest_result_callback(), snapshot_result_run_lifecycle(),
                snapshot_tracking_result_callbacks())
        return outcome, observed, first, second

    def test_clean_dual_tracking_callback_bindings_are_accepted(self):
        first, second = self.make_results()
        self.assertTrue(verify_factory_probe_verdict_execution(
            first, second, snapshot_result_verdict_method(),
            snapshot_subtest_result_callback(), snapshot_result_run_lifecycle(),
            snapshot_tracking_result_callbacks()))

    def test_first_verdict_cannot_shadow_own_tracking_callback(self):
        outcome, observed, first, second = self.verify_with_mutation(
            lambda result, first, second: setattr(first, "addSuccess", lambda test: None)
            if result is first else None)
        self.assertFalse(outcome)
        self.assertEqual([first], observed)

    def test_first_verdict_cannot_shadow_other_tracking_callback(self):
        outcome, observed, first, second = self.verify_with_mutation(
            lambda result, first, second: setattr(second, "addFailure", lambda test, err: None)
            if result is first else None)
        self.assertFalse(outcome)
        self.assertEqual([first], observed)

    def test_second_verdict_cannot_shadow_first_tracking_callback(self):
        outcome, observed, first, second = self.verify_with_mutation(
            lambda result, first, second: setattr(first, "startTest", lambda test: None)
            if result is second else None)
        self.assertFalse(outcome)
        self.assertEqual([first, second], observed)

    def test_second_verdict_cannot_install_foreign_tracking_callback(self):
        outcome, observed, first, second = self.verify_with_mutation(
            lambda result, first, second: setattr(second, "stopTest", first.stopTest)
            if result is second else None)
        self.assertFalse(outcome)
        self.assertEqual([first, second], observed)


class DualProbeUpstreamCallbackContinuityV109Tests(unittest.TestCase):
    def make_results(self):
        return (TrackingTextTestResult(StringIO(), True, 2),
                TrackingTextTestResult(StringIO(), True, 2))

    def verify_with_mutation(self, mutate):
        first, second = self.make_results()
        original = verify_executed_result_verdict_consistency
        observed = []
        def observe(result, snapshot):
            observed.append(result)
            verdict = original(result, snapshot)
            mutate(result, first, second)
            return verdict
        with patch("pp_recovery_strict_ci_runner.verify_executed_result_verdict_consistency",
                   side_effect=observe):
            outcome = verify_factory_probe_verdict_execution(
                first, second, snapshot_result_verdict_method(),
                snapshot_subtest_result_callback(), snapshot_result_run_lifecycle(),
                snapshot_tracking_result_callbacks())
        return outcome, observed, first, second

    def test_clean_upstream_base_and_text_callbacks_remain_valid(self):
        first, second = self.make_results()
        self.assertTrue(verify_factory_probe_verdict_execution(
            first, second, snapshot_result_verdict_method(),
            snapshot_subtest_result_callback(), snapshot_result_run_lifecycle(),
            snapshot_tracking_result_callbacks()))

    def test_first_verdict_cannot_replace_base_add_success(self):
        original = unittest.TestResult.addSuccess
        def mutate(result, first, second):
            if result is first:
                unittest.TestResult.addSuccess = lambda self, test: None
        try:
            outcome, observed, first, second = self.verify_with_mutation(mutate)
            self.assertFalse(outcome)
            self.assertEqual([first], observed)
        finally:
            unittest.TestResult.addSuccess = original

    def test_first_verdict_cannot_replace_text_add_failure(self):
        original = unittest.TextTestResult.addFailure
        def mutate(result, first, second):
            if result is first:
                unittest.TextTestResult.addFailure = lambda self, test, err: None
        try:
            outcome, observed, first, second = self.verify_with_mutation(mutate)
            self.assertFalse(outcome)
            self.assertEqual([first], observed)
        finally:
            unittest.TextTestResult.addFailure = original

    def test_second_verdict_cannot_change_base_callback_defaults(self):
        original = unittest.TestResult.addSuccess.__defaults__
        def mutate(result, first, second):
            if result is second:
                unittest.TestResult.addSuccess.__defaults__ = (None,)
        try:
            outcome, observed, first, second = self.verify_with_mutation(mutate)
            self.assertFalse(outcome)
            self.assertEqual([first, second], observed)
        finally:
            unittest.TestResult.addSuccess.__defaults__ = original

    def test_second_verdict_cannot_change_text_callback_metadata(self):
        fn = unittest.TextTestResult.addFailure
        original = dict(fn.__dict__)
        def mutate(result, first, second):
            if result is second:
                fn.__dict__["pp_probe_override"] = "denied"
        try:
            outcome, observed, first, second = self.verify_with_mutation(mutate)
            self.assertFalse(outcome)
            self.assertEqual([first, second], observed)
        finally:
            fn.__dict__.clear()
            fn.__dict__.update(original)


class AnchoredUpstreamFactorySnapshotV110Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(verbosity=2, resultclass=TrackingTextTestResult)

    def verify_with(self, base, text):
        return verify_runner_result_factory_output(
            self.make_runner(), snapshot_tracking_result_callbacks(),
            snapshot_subtest_result_callback(), snapshot_result_run_lifecycle(),
            snapshot_result_verdict_method(), base, text)

    def test_original_upstream_snapshots_are_accepted(self):
        self.assertTrue(self.verify_with(
            snapshot_base_result_callbacks(), snapshot_text_result_callbacks()))

    def test_base_callback_rebinding_after_preflight_is_rejected(self):
        base, text = snapshot_base_result_callbacks(), snapshot_text_result_callbacks()
        with patch.object(unittest.TestResult, "addSuccess", lambda self, test: None):
            self.assertFalse(self.verify_with(base, text))

    def test_text_callback_rebinding_after_preflight_is_rejected(self):
        base, text = snapshot_base_result_callbacks(), snapshot_text_result_callbacks()
        with patch.object(unittest.TextTestResult, "addFailure",
                          lambda self, test, err: None):
            self.assertFalse(self.verify_with(base, text))

    def test_invalid_supplied_base_snapshot_is_denied(self):
        self.assertFalse(self.verify_with(
            {"invalid": ("unexpected",)}, snapshot_text_result_callbacks()))

    def test_runner_forwards_both_original_upstream_snapshots(self):
        from pp_recovery_ci_inventory import audit_security_inventory
        inventory = audit_security_inventory(SUITES)
        seen = []
        original = verify_runner_result_factory_output
        def observe(runner, callbacks, subtests, lifecycle, verdict, base, text):
            seen.append((base, text))
            return original(runner, callbacks, subtests, lifecycle, verdict, base, text)
        with patch("pp_recovery_strict_ci_runner.audit_security_inventory",
                   return_value=inventory):
            with patch("pp_recovery_strict_ci_runner.verify_runner_result_factory_output",
                       side_effect=observe):
                with redirect_stdout(StringIO()):
                    self.assertEqual(0, run())
        self.assertEqual(1, len(seen))
        self.assertEqual(set(seen[0][0]), set(snapshot_base_result_callbacks()))
        self.assertEqual(set(seen[0][1]), set(snapshot_text_result_callbacks()))
        self.assertTrue(verify_base_result_callback_parameters(seen[0][0]))
        self.assertTrue(verify_text_result_callback_parameters(seen[0][1]))


class DualProbeNamespaceContinuityV111Tests(unittest.TestCase):
    def make_results(self):
        return (TrackingTextTestResult(StringIO(), True, 2),
                TrackingTextTestResult(StringIO(), True, 2))

    def verify_with_mutation(self, mutate):
        first, second = self.make_results()
        original = verify_executed_result_verdict_consistency
        observed = []
        def observe(result, snapshot):
            observed.append(result)
            verdict = original(result, snapshot)
            mutate(result, first, second)
            return verdict
        with patch("pp_recovery_strict_ci_runner.verify_executed_result_verdict_consistency",
                   side_effect=observe):
            outcome = verify_factory_probe_verdict_execution(
                first, second, snapshot_result_verdict_method(),
                snapshot_subtest_result_callback(), snapshot_result_run_lifecycle(),
                snapshot_tracking_result_callbacks())
        return outcome, observed, first, second

    def test_clean_probe_namespaces_remain_stable(self):
        first, second = self.make_results()
        self.assertTrue(verify_factory_probe_verdict_execution(
            first, second, snapshot_result_verdict_method(),
            snapshot_subtest_result_callback(), snapshot_result_run_lifecycle(),
            snapshot_tracking_result_callbacks()))

    def test_first_verdict_cannot_add_own_hidden_attribute(self):
        outcome, observed, first, second = self.verify_with_mutation(
            lambda result, first, second: setattr(first, "pp_hidden", "injected")
            if result is first else None)
        self.assertFalse(outcome)
        self.assertEqual([first], observed)

    def test_first_verdict_cannot_add_other_hidden_attribute(self):
        outcome, observed, first, second = self.verify_with_mutation(
            lambda result, first, second: setattr(second, "pp_hidden", "injected")
            if result is first else None)
        self.assertFalse(outcome)
        self.assertEqual([first], observed)

    def test_second_verdict_cannot_add_first_hidden_attribute(self):
        outcome, observed, first, second = self.verify_with_mutation(
            lambda result, first, second: setattr(first, "pp_hidden", "injected")
            if result is second else None)
        self.assertFalse(outcome)
        self.assertEqual([first, second], observed)

    def test_second_verdict_cannot_delete_existing_first_attribute(self):
        outcome, observed, first, second = self.verify_with_mutation(
            lambda result, first, second: delattr(first, "testsRun")
            if result is second else None)
        self.assertFalse(outcome)
        self.assertEqual([first, second], observed)


class DualProbeAttributeValueContinuityV112Tests(unittest.TestCase):
    def make_results(self):
        return (TrackingTextTestResult(StringIO(), True, 2),
                TrackingTextTestResult(StringIO(), True, 2))

    def verify_with_mutation(self, mutate):
        first, second = self.make_results()
        original = verify_executed_result_verdict_consistency
        observed = []
        def observe(result, snapshot):
            observed.append(result)
            verdict = original(result, snapshot)
            mutate(result, first, second)
            return verdict
        with patch("pp_recovery_strict_ci_runner.verify_executed_result_verdict_consistency",
                   side_effect=observe):
            outcome = verify_factory_probe_verdict_execution(
                first, second, snapshot_result_verdict_method(),
                snapshot_subtest_result_callback(), snapshot_result_run_lifecycle(),
                snapshot_tracking_result_callbacks())
        return outcome, observed, first, second

    def test_clean_probe_attribute_values_remain_stable(self):
        first, second = self.make_results()
        self.assertTrue(verify_factory_probe_verdict_execution(
            first, second, snapshot_result_verdict_method(),
            snapshot_subtest_result_callback(), snapshot_result_run_lifecycle(),
            snapshot_tracking_result_callbacks()))

    def test_first_verdict_cannot_change_own_verbosity(self):
        outcome, observed, first, second = self.verify_with_mutation(
            lambda result, first, second: setattr(first, "verbosity", 99)
            if result is first else None)
        self.assertFalse(outcome)
        self.assertEqual([first], observed)

    def test_first_verdict_cannot_change_other_descriptions(self):
        outcome, observed, first, second = self.verify_with_mutation(
            lambda result, first, second: setattr(second, "descriptions", False)
            if result is first else None)
        self.assertFalse(outcome)
        self.assertEqual([first], observed)

    def test_second_verdict_cannot_replace_first_stream(self):
        outcome, observed, first, second = self.verify_with_mutation(
            lambda result, first, second: setattr(first, "stream", StringIO())
            if result is second else None)
        self.assertFalse(outcome)
        self.assertEqual([first, second], observed)

    def test_second_verdict_cannot_change_own_verbosity_type(self):
        outcome, observed, first, second = self.verify_with_mutation(
            lambda result, first, second: setattr(second, "verbosity", "2")
            if result is second else None)
        self.assertFalse(outcome)
        self.assertEqual([first, second], observed)


class FactoryProbeRunnerConfigurationBindingV113Tests(unittest.TestCase):
    def make_probe_triplet(self):
        runner = unittest.TextTestRunner(verbosity=2, resultclass=TrackingTextTestResult)
        return runner, runner._makeResult(), runner._makeResult()

    def test_both_probes_match_runner_settings(self):
        runner, first, second = self.make_probe_triplet()
        self.assertTrue(verify_factory_probe_runner_configuration_binding(
            runner, first, second))

    def test_first_probe_cannot_redirect_output_stream(self):
        runner, first, second = self.make_probe_triplet()
        first.stream = StringIO()
        self.assertFalse(verify_factory_probe_runner_configuration_binding(
            runner, first, second))

    def test_second_probe_cannot_change_descriptions(self):
        runner, first, second = self.make_probe_triplet()
        second.descriptions = not runner.descriptions
        self.assertFalse(verify_factory_probe_runner_configuration_binding(
            runner, first, second))

    def test_second_probe_cannot_change_verbosity_derived_show_all(self):
        runner, first, second = self.make_probe_triplet()
        second.showAll = False
        self.assertFalse(verify_factory_probe_runner_configuration_binding(
            runner, first, second))

    def test_factory_fails_closed_when_runner_configuration_binding_denies(self):
        runner, first, second = self.make_probe_triplet()
        with patch("pp_recovery_strict_ci_runner.verify_factory_probe_runner_configuration_binding",
                   return_value=False):
            self.assertFalse(verify_runner_result_factory_output(
                runner, snapshot_tracking_result_callbacks(),
                snapshot_subtest_result_callback(), snapshot_result_run_lifecycle(),
                snapshot_result_verdict_method()))


class FactoryRunnerStreamDelegateV114Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_authentic_stream_wrapper_delegate_is_accepted(self):
        from pp_recovery_strict_ci_runner import (
            snapshot_factory_runner_stream_delegate,
            verify_factory_runner_stream_delegate,
        )
        runner = self.make_runner()
        snapshot = snapshot_factory_runner_stream_delegate(runner)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_runner_stream_delegate(runner, snapshot))

    def test_delegate_swap_with_unchanged_wrapper_is_denied(self):
        from pp_recovery_strict_ci_runner import (
            snapshot_factory_runner_stream_delegate,
            verify_factory_runner_stream_delegate,
        )
        runner = self.make_runner()
        wrapper = runner.stream
        snapshot = snapshot_factory_runner_stream_delegate(runner)
        wrapper.stream = StringIO()
        self.assertIs(runner.stream, wrapper)
        self.assertFalse(verify_factory_runner_stream_delegate(runner, snapshot))

    def test_instance_writer_shadow_is_denied(self):
        from pp_recovery_strict_ci_runner import (
            snapshot_factory_runner_stream_delegate,
            verify_factory_runner_stream_delegate,
        )
        runner = self.make_runner()
        snapshot = snapshot_factory_runner_stream_delegate(runner)
        runner.stream.write = lambda text: None
        self.assertFalse(verify_factory_runner_stream_delegate(runner, snapshot))
        self.assertIsNone(snapshot_factory_runner_stream_delegate(runner))

    def test_first_factory_call_delegate_redirect_fails_closed(self):
        runner = self.make_runner()
        original = unittest.TextTestRunner._makeResult
        def redirected(self):
            self.stream.stream = StringIO()
            return original(self)
        with patch.object(unittest.TextTestRunner, "_makeResult", redirected):
            self.assertFalse(verify_runner_result_factory_output(
                runner, snapshot_tracking_result_callbacks()))

    def test_second_factory_call_delegate_redirect_fails_closed(self):
        runner = self.make_runner()
        original = unittest.TextTestRunner._makeResult
        calls = [0]
        def redirected(self):
            calls[0] += 1
            if calls[0] == 2:
                self.stream.stream = StringIO()
            return original(self)
        with patch.object(unittest.TextTestRunner, "_makeResult", redirected):
            self.assertFalse(verify_runner_result_factory_output(
                runner, snapshot_tracking_result_callbacks()))
        self.assertEqual(2, calls[0])


class NestedStreamDispatchIntegrityV115Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def verify_pair(self, runner, delegate, dispatch):
        from pp_recovery_strict_ci_runner import verify_factory_stream_dispatch
        return verify_factory_stream_dispatch(runner, delegate, dispatch)

    def snapshots(self, runner):
        from pp_recovery_strict_ci_runner import (
            snapshot_factory_runner_stream_delegate,
            snapshot_factory_stream_dispatch,
        )
        return (snapshot_factory_runner_stream_delegate(runner),
                snapshot_factory_stream_dispatch(runner))

    def test_normal_nested_writer_dispatch_is_accepted(self):
        runner = self.make_runner()
        delegate, dispatch = self.snapshots(runner)
        self.assertIsNotNone(dispatch)
        self.assertTrue(self.verify_pair(runner, delegate, dispatch))

    def test_delegate_instance_write_shadow_is_denied(self):
        class WritableSink:
            def write(self, text):
                return len(text)
            def flush(self):
                return None
        runner = unittest.TextTestRunner(
            stream=WritableSink(), verbosity=2, resultclass=TrackingTextTestResult)
        delegate, dispatch = self.snapshots(runner)
        runner.stream.stream.write = lambda text: None
        self.assertFalse(self.verify_pair(runner, delegate, dispatch))

    def test_delegate_class_write_rebinding_is_denied(self):
        runner = self.make_runner()
        delegate, dispatch = self.snapshots(runner)
        # Use an editable sink type for a safe class-method mutation fixture.
        class WritableSink:
            def write(self, text):
                return len(text)
            def flush(self):
                return None
        runner = unittest.TextTestRunner(
            stream=WritableSink(), verbosity=2,
            resultclass=TrackingTextTestResult)
        delegate, dispatch = self.snapshots(runner)
        saved = WritableSink.write
        try:
            WritableSink.write = lambda self, text: 0
            self.assertFalse(self.verify_pair(runner, delegate, dispatch))
        finally:
            WritableSink.write = saved

    def test_wrapper_class_writeln_rebinding_is_denied(self):
        runner = self.make_runner()
        delegate, dispatch = self.snapshots(runner)
        wrapper_type = type(runner.stream)
        original = wrapper_type.writeln
        try:
            wrapper_type.writeln = lambda self, value="": None
            self.assertFalse(self.verify_pair(runner, delegate, dispatch))
        finally:
            wrapper_type.writeln = original

    def test_factory_rejects_delegate_writer_shadow_after_first_call(self):
        class WritableSink:
            def write(self, text):
                return len(text)
            def flush(self):
                return None
        runner = unittest.TextTestRunner(
            stream=WritableSink(), verbosity=2, resultclass=TrackingTextTestResult)
        original = unittest.TextTestRunner._makeResult
        def redirected(self):
            result = original(self)
            self.stream.stream.write = lambda text: None
            return result
        with patch.object(unittest.TextTestRunner, "_makeResult", redirected):
            self.assertFalse(verify_runner_result_factory_output(
                runner, snapshot_tracking_result_callbacks()))


class NestedStreamMethodCodeV116Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def snapshots(self, runner):
        from pp_recovery_strict_ci_runner import (
            snapshot_factory_runner_stream_delegate,
            snapshot_factory_stream_dispatch,
            snapshot_factory_stream_method_code,
        )
        delegate = snapshot_factory_runner_stream_delegate(runner)
        dispatch = snapshot_factory_stream_dispatch(runner)
        code = snapshot_factory_stream_method_code(dispatch)
        return delegate, dispatch, code

    def verify(self, runner, snapshots):
        from pp_recovery_strict_ci_runner import verify_factory_stream_method_code
        return verify_factory_stream_method_code(runner, *snapshots)

    def test_authentic_wrapper_method_code_is_accepted(self):
        runner = self.make_runner()
        snapshot = self.snapshots(runner)
        self.assertIsNotNone(snapshot[-1])
        self.assertTrue(self.verify(runner, snapshot))

    def test_in_place_writeln_code_mutation_is_denied(self):
        runner = self.make_runner()
        snapshot = self.snapshots(runner)
        fn = snapshot[1][2]
        original = fn.__code__
        def replacement(self, value=""):
            return None
        try:
            fn.__code__ = replacement.__code__
            self.assertFalse(self.verify(runner, snapshot))
        finally:
            fn.__code__ = original

    def test_in_place_getattr_code_mutation_is_denied(self):
        runner = self.make_runner()
        snapshot = self.snapshots(runner)
        fn = snapshot[1][1]
        original = fn.__code__
        def replacement(self, name):
            return None
        try:
            fn.__code__ = replacement.__code__
            self.assertFalse(self.verify(runner, snapshot))
        finally:
            fn.__code__ = original

    def test_writeln_default_parameter_swap_is_denied(self):
        runner = self.make_runner()
        snapshot = self.snapshots(runner)
        fn = snapshot[1][2]
        original = fn.__defaults__
        try:
            fn.__defaults__ = ("forged",)
            self.assertFalse(self.verify(runner, snapshot))
        finally:
            fn.__defaults__ = original

    def test_factory_rejects_method_code_mutation_during_first_call(self):
        runner = self.make_runner()
        original_factory = unittest.TextTestRunner._makeResult
        fn = type(runner.stream).writeln
        original_code = fn.__code__
        def replacement(self, value=""):
            return None
        def tampered_factory(self):
            result = original_factory(self)
            fn.__code__ = replacement.__code__
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult",
                              tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            fn.__code__ = original_code


class StreamMethodMetadataV117Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def snapshots(self, runner):
        from pp_recovery_strict_ci_runner import (
            snapshot_factory_stream_dispatch,
            snapshot_factory_stream_method_code,
            snapshot_factory_stream_method_metadata,
        )
        dispatch = snapshot_factory_stream_dispatch(runner)
        code = snapshot_factory_stream_method_code(dispatch)
        return code, snapshot_factory_stream_method_metadata(code)

    def verify(self, snapshots):
        from pp_recovery_strict_ci_runner import verify_factory_stream_method_metadata
        return verify_factory_stream_method_metadata(*snapshots)

    def test_authentic_metadata_is_accepted(self):
        snapshot = self.snapshots(self.make_runner())
        self.assertIsNotNone(snapshot[1])
        self.assertTrue(self.verify(snapshot))

    def test_writeln_function_attribute_injection_is_denied(self):
        snapshot = self.snapshots(self.make_runner())
        fn = snapshot[0][1][0]
        try:
            fn.pp_v117_marker = object()
            self.assertFalse(self.verify(snapshot))
        finally:
            del fn.pp_v117_marker

    def test_getattr_annotation_injection_is_denied(self):
        snapshot = self.snapshots(self.make_runner())
        fn = snapshot[0][0][0]
        original = dict(fn.__annotations__)
        try:
            fn.__annotations__["pp_v117_marker"] = "str"
            self.assertFalse(self.verify(snapshot))
        finally:
            fn.__annotations__.clear()
            fn.__annotations__.update(original)

    def test_writeln_qualname_replacement_is_denied(self):
        snapshot = self.snapshots(self.make_runner())
        fn = snapshot[0][1][0]
        original = fn.__qualname__
        try:
            fn.__qualname__ = "forged_writeln"
            self.assertFalse(self.verify(snapshot))
        finally:
            fn.__qualname__ = original

    def test_first_factory_call_metadata_mutation_fails_closed(self):
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original_factory = unittest.TextTestRunner._makeResult
        def tampered_factory(self):
            result = original_factory(self)
            fn.pp_v117_marker = object()
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v117_marker"):
                del fn.pp_v117_marker


class NestedMethodMetadataV118Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def snapshots(self, runner):
        from pp_recovery_strict_ci_runner import (
            snapshot_factory_stream_dispatch,
            snapshot_factory_stream_method_code,
            snapshot_factory_stream_method_metadata,
            snapshot_factory_nested_method_metadata,
        )
        dispatch = snapshot_factory_stream_dispatch(runner)
        code = snapshot_factory_stream_method_code(dispatch)
        metadata = snapshot_factory_stream_method_metadata(code)
        return metadata, snapshot_factory_nested_method_metadata(metadata)

    def verify(self, snapshots):
        from pp_recovery_strict_ci_runner import verify_factory_nested_method_metadata
        return verify_factory_nested_method_metadata(*snapshots)

    def test_authentic_nested_method_metadata_is_accepted(self):
        snapshots = self.snapshots(self.make_runner())
        self.assertIsNotNone(snapshots[1])
        self.assertTrue(self.verify(snapshots))

    def test_nested_function_attribute_list_mutation_is_denied(self):
        fn = type(self.make_runner().stream).writeln
        fn.pp_v118_nested = {"items": ["clean"]}
        try:
            snapshots = self.snapshots(self.make_runner())
            fn.pp_v118_nested["items"].append("forged")
            self.assertFalse(self.verify(snapshots))
        finally:
            del fn.pp_v118_nested

    def test_nested_annotation_dictionary_mutation_is_denied(self):
        fn = type(self.make_runner().stream).writeln
        original = dict(fn.__annotations__)
        try:
            fn.__annotations__["pp_v118_nested"] = {"rules": ["safe"]}
            snapshots = self.snapshots(self.make_runner())
            fn.__annotations__["pp_v118_nested"]["rules"][0] = "forged"
            self.assertFalse(self.verify(snapshots))
        finally:
            fn.__annotations__.clear()
            fn.__annotations__.update(original)

    def test_cyclic_metadata_is_denied_without_recursing(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        cycle = []
        cycle.append(cycle)
        self.assertIsNone(freeze_factory_metadata_tree(cycle))

    def test_first_factory_call_nested_metadata_mutation_is_denied(self):
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        fn.pp_v118_nested = {"items": ["clean"]}
        original = unittest.TextTestRunner._makeResult
        def tampered_factory(self):
            result = original(self)
            fn.pp_v118_nested["items"].append("forged")
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            del fn.pp_v118_nested


class StreamParameterStateV119Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def snapshots(self, runner):
        from pp_recovery_strict_ci_runner import (
            snapshot_factory_stream_dispatch,
            snapshot_factory_stream_method_code,
            snapshot_factory_stream_parameter_state,
        )
        dispatch = snapshot_factory_stream_dispatch(runner)
        code = snapshot_factory_stream_method_code(dispatch)
        return code, snapshot_factory_stream_parameter_state(code)

    def verify(self, snapshots):
        from pp_recovery_strict_ci_runner import verify_factory_stream_parameter_state
        return verify_factory_stream_parameter_state(*snapshots)

    def test_authentic_parameter_state_is_accepted(self):
        snapshots = self.snapshots(self.make_runner())
        self.assertIsNotNone(snapshots[1])
        self.assertTrue(self.verify(snapshots))

    def test_nested_positional_default_mutation_is_denied(self):
        fn = type(self.make_runner().stream).writeln
        original = fn.__defaults__
        try:
            fn.__defaults__ = (["clean"],)
            snapshots = self.snapshots(self.make_runner())
            fn.__defaults__[0].append("forged")
            self.assertFalse(self.verify(snapshots))
        finally:
            fn.__defaults__ = original

    def test_nested_keyword_default_mutation_is_denied(self):
        fn = type(self.make_runner().stream).writeln
        original = fn.__kwdefaults__
        try:
            fn.__kwdefaults__ = {"options": {"rules": ["clean"]}}
            snapshots = self.snapshots(self.make_runner())
            fn.__kwdefaults__["options"]["rules"].append("forged")
            self.assertFalse(self.verify(snapshots))
        finally:
            fn.__kwdefaults__ = original

    def test_cyclic_keyword_default_is_rejected(self):
        fn = type(self.make_runner().stream).writeln
        original = fn.__kwdefaults__
        cycle = []
        cycle.append(cycle)
        try:
            fn.__kwdefaults__ = {"cycle": cycle}
            snapshots = self.snapshots(self.make_runner())
            self.assertIsNone(snapshots[1])
        finally:
            fn.__kwdefaults__ = original

    def test_first_factory_call_changes_nested_default_fails_closed(self):
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original_defaults = fn.__defaults__
        original_factory = unittest.TextTestRunner._makeResult
        try:
            fn.__defaults__ = (["clean"],)
            def tampered_factory(self):
                result = original_factory(self)
                fn.__defaults__[0].append("forged")
                return result
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            fn.__defaults__ = original_defaults


class OrderedMetadataIntegrityV120Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_unchanged_dictionary_order_is_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        value = {"first": {"a": 1, "b": 2}, "second": ["clean"]}
        original = freeze_factory_metadata_tree(value)
        self.assertIsNotNone(original)
        self.assertTrue(verify_factory_metadata_tree(value, original))

    def test_reinsertion_changes_order_and_is_denied(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        value = {"first": 1, "second": 2}
        original = freeze_factory_metadata_tree(value)
        saved = value.pop("first")
        value["first"] = saved
        self.assertEqual({"first": 1, "second": 2}, value)
        self.assertFalse(verify_factory_metadata_tree(value, original))

    def test_nested_function_attribute_reorder_is_denied(self):
        from pp_recovery_strict_ci_runner import (
            snapshot_factory_stream_dispatch, snapshot_factory_stream_method_code,
            snapshot_factory_stream_method_metadata,
            snapshot_factory_nested_method_metadata,
            verify_factory_nested_method_metadata,
        )
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        fn.pp_v120_order = {"alpha": 1, "beta": 2}
        try:
            code = snapshot_factory_stream_method_code(
                snapshot_factory_stream_dispatch(runner))
            metadata = snapshot_factory_stream_method_metadata(code)
            nested = snapshot_factory_nested_method_metadata(metadata)
            assert nested is not None
            value = fn.pp_v120_order.pop("alpha")
            fn.pp_v120_order["alpha"] = value
            self.assertFalse(verify_factory_nested_method_metadata(metadata, nested))
        finally:
            del fn.pp_v120_order

    def test_keyword_default_order_mutation_is_denied(self):
        from pp_recovery_strict_ci_runner import (
            snapshot_factory_stream_dispatch, snapshot_factory_stream_method_code,
            snapshot_factory_stream_parameter_state, verify_factory_stream_parameter_state,
        )
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        previous = fn.__kwdefaults__
        try:
            fn.__kwdefaults__ = {"options": {"alpha": 1, "beta": 2}}
            code = snapshot_factory_stream_method_code(
                snapshot_factory_stream_dispatch(runner))
            parameters = snapshot_factory_stream_parameter_state(code)
            self.assertIsNotNone(parameters)
            value = fn.__kwdefaults__["options"].pop("alpha")
            fn.__kwdefaults__["options"]["alpha"] = value
            self.assertFalse(verify_factory_stream_parameter_state(code, parameters))
        finally:
            fn.__kwdefaults__ = previous

    def test_factory_probe_reordering_metadata_fails_closed(self):
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        fn.pp_v120_order = {"alpha": 1, "beta": 2}
        original = unittest.TextTestRunner._makeResult
        def tampered_factory(self):
            result = original(self)
            value = fn.pp_v120_order.pop("alpha")
            fn.pp_v120_order["alpha"] = value
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            del fn.pp_v120_order


class NestedContainerIdentityV121Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_unchanged_shared_containers_are_accepted(self):
        from pp_recovery_strict_ci_runner import (
            snapshot_factory_container_identity, verify_factory_container_identity,
        )
        shared = ["clean"]
        root = {"left": shared, "right": shared}
        saved = snapshot_factory_container_identity(root)
        self.assertIsNotNone(saved)
        self.assertTrue(verify_factory_container_identity(root, saved))

    def test_equal_content_nested_list_replacement_is_denied(self):
        from pp_recovery_strict_ci_runner import (
            snapshot_factory_container_identity, verify_factory_container_identity,
            verify_factory_metadata_tree, freeze_factory_metadata_tree,
        )
        root = {"nested": ["same"]}
        saved = snapshot_factory_container_identity(root)
        structural = freeze_factory_metadata_tree(root)
        root["nested"] = ["same"]
        self.assertTrue(verify_factory_metadata_tree(root, structural))
        self.assertFalse(verify_factory_container_identity(root, saved))

    def test_split_shared_alias_is_denied(self):
        from pp_recovery_strict_ci_runner import (
            snapshot_factory_container_identity, verify_factory_container_identity,
        )
        shared = ["equal"]
        root = {"a": shared, "b": shared}
        saved = snapshot_factory_container_identity(root)
        root["b"] = ["equal"]
        self.assertFalse(verify_factory_container_identity(root, saved))

    def test_replaced_keyword_default_nested_container_is_denied(self):
        from pp_recovery_strict_ci_runner import (
            snapshot_factory_stream_dispatch, snapshot_factory_stream_method_code,
            snapshot_factory_stream_container_identities,
            verify_factory_stream_container_identities,
        )
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = fn.__kwdefaults__
        try:
            fn.__kwdefaults__ = {"options": {"rules": ["safe"]}}
            code = snapshot_factory_stream_method_code(
                snapshot_factory_stream_dispatch(runner))
            saved = snapshot_factory_stream_container_identities(code)
            self.assertIsNotNone(saved)
            fn.__kwdefaults__["options"]["rules"] = ["safe"]
            self.assertFalse(verify_factory_stream_container_identities(code, saved))
        finally:
            fn.__kwdefaults__ = original

    def test_factory_probe_equal_content_container_swap_denied(self):
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        fn.pp_v121_nested = {"items": ["safe"]}
        original = unittest.TextTestRunner._makeResult
        def tampered_factory(self):
            result = original(self)
            fn.pp_v121_nested["items"] = ["safe"]
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            del fn.pp_v121_nested


class ExactFloatMetadataV122Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_finite_float_snapshot_is_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        value = {"numbers": [1.25, -0.0, 0.0]}
        saved = freeze_factory_metadata_tree(value)
        self.assertIsNotNone(saved)
        self.assertTrue(verify_factory_metadata_tree(value, saved))

    def test_signed_zero_replacement_is_denied(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        values = {"zero": -0.0}
        saved = freeze_factory_metadata_tree(values)
        values["zero"] = 0.0
        self.assertEqual(-0.0, values["zero"])
        self.assertFalse(verify_factory_metadata_tree(values, saved))

    def test_nonfinite_float_metadata_is_rejected(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        for invalid in (float("nan"), float("inf"), -float("inf")):
            with self.subTest(value=str(invalid)):
                self.assertIsNone(freeze_factory_metadata_tree({"value": invalid}))

    def test_nested_function_annotation_float_replacement_is_denied(self):
        from pp_recovery_strict_ci_runner import (
            snapshot_factory_stream_dispatch, snapshot_factory_stream_method_code,
            snapshot_factory_stream_method_metadata,
            snapshot_factory_nested_method_metadata,
            verify_factory_nested_method_metadata,
        )
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = dict(fn.__annotations__)
        try:
            fn.__annotations__["pp_v122_float"] = {"zero": -0.0}
            code = snapshot_factory_stream_method_code(
                snapshot_factory_stream_dispatch(runner))
            metadata = snapshot_factory_stream_method_metadata(code)
            nested = snapshot_factory_nested_method_metadata(metadata)
            self.assertIsNotNone(nested)
            fn.__annotations__["pp_v122_float"]["zero"] = 0.0
            self.assertFalse(verify_factory_nested_method_metadata(metadata, nested))
        finally:
            fn.__annotations__.clear()
            fn.__annotations__.update(original)

    def test_factory_probe_signed_zero_change_fails_closed(self):
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        fn.pp_v122_float = {"zero": -0.0}
        original = unittest.TextTestRunner._makeResult
        def tampered_factory(self):
            result = original(self)
            fn.pp_v122_float["zero"] = 0.0
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            del fn.pp_v122_float


class MutableByteBufferContinuityV123Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_authentic_mutable_buffer_is_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
            snapshot_factory_container_identity, verify_factory_container_identity,
        )
        value = {"buffer": bytearray(b"safe")}
        snapshot = freeze_factory_metadata_tree(value)
        identity = snapshot_factory_container_identity(value)
        self.assertIsNotNone(snapshot)
        self.assertIsNotNone(identity)
        self.assertTrue(verify_factory_metadata_tree(value, snapshot))
        self.assertTrue(verify_factory_container_identity(value, identity))

    def test_in_place_bytearray_write_is_denied(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        value = {"buffer": bytearray(b"safe")}
        snapshot = freeze_factory_metadata_tree(value)
        value["buffer"][0] = ord("f")
        self.assertFalse(verify_factory_metadata_tree(value, snapshot))

    def test_equal_content_bytearray_replacement_is_denied(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
            snapshot_factory_container_identity, verify_factory_container_identity,
        )
        value = {"buffer": bytearray(b"safe")}
        snapshot = freeze_factory_metadata_tree(value)
        identity = snapshot_factory_container_identity(value)
        value["buffer"] = bytearray(b"safe")
        self.assertTrue(verify_factory_metadata_tree(value, snapshot))
        self.assertFalse(verify_factory_container_identity(value, identity))

    def test_large_buffers_and_memoryviews_fail_closed(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        self.assertIsNone(freeze_factory_metadata_tree(
            {"buffer": bytearray(65537)}))
        self.assertIsNone(freeze_factory_metadata_tree(
            {"buffer": memoryview(bytearray(b"safe"))}))

    def test_factory_probe_bytearray_mutation_is_denied(self):
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        fn.pp_v123_buffer = bytearray(b"safe")
        original = unittest.TextTestRunner._makeResult
        def tampered_factory(self):
            result = original(self)
            fn.pp_v123_buffer[0] = ord("f")
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            del fn.pp_v123_buffer


class UnorderedCollectionQuarantineV124Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_authentic_supported_containers_remain_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"ordered": ["safe", {"key": "value"}]}
        frozen = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(frozen)
        self.assertTrue(verify_factory_metadata_tree(metadata, frozen))

    def test_mutable_set_is_rejected(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        self.assertIsNone(freeze_factory_metadata_tree({"set": {"safe"}}))

    def test_frozenset_is_rejected(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        self.assertIsNone(freeze_factory_metadata_tree(
            {"unordered": frozenset(("safe", "fixed"))}))

    def test_nested_unordered_containers_are_rejected(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        metadata = {"layers": [{"hidden": {7}}]}
        self.assertIsNone(freeze_factory_metadata_tree(metadata))
        self.assertIsNone(freeze_factory_metadata_tree(
            {"layers": [{"hidden": frozenset({7})}]}))

    def test_factory_probe_injecting_set_fails_closed(self):
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        def tampered_factory(self):
            result = original(self)
            fn.pp_v124_unordered = {1, 2}
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v124_unordered"):
                del fn.pp_v124_unordered


class MutableStdlibContainerQuarantineV125Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_builtin_metadata_remains_supported(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        value = {"history": ["safe", {"revision": 125}]}
        snapshot = freeze_factory_metadata_tree(value)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(value, snapshot))

    def test_mutable_deque_and_array_are_quarantined(self):
        import array
        import collections
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        self.assertIsNone(freeze_factory_metadata_tree(
            {"deque": collections.deque(("safe",))}))
        self.assertIsNone(freeze_factory_metadata_tree(
            {"array": array.array("B", [1, 2, 3])}))

    def test_mapping_proxy_and_mapping_subclasses_are_quarantined(self):
        import collections
        import types
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        candidates = (
            types.MappingProxyType({"safe": True}),
            collections.defaultdict(list, {"safe": [1]}),
            collections.OrderedDict((("safe", 1),)),
            collections.Counter({"safe": 1}),
        )
        for value in candidates:
            with self.subTest(container=type(value).__name__):
                self.assertIsNone(freeze_factory_metadata_tree({"value": value}))

    def test_user_collections_nested_in_metadata_are_quarantined(self):
        import collections
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"value": collections.UserDict({"safe": 1})}]}))
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"value": collections.UserList(["safe"])}]}))

    def test_first_factory_call_injecting_deque_fails_closed(self):
        import collections
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        def tampered_factory(self):
            result = original(self)
            fn.pp_v125_deque = collections.deque(["forged"])
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v125_deque"):
                del fn.pp_v125_deque


class MutableObjectAndStreamQuarantineV126Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_supported_exact_builtin_metadata_remains_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        value = {"ordered": [{"state": "safe"}, bytearray(b"verified")]}
        saved = freeze_factory_metadata_tree(value)
        self.assertIsNotNone(saved)
        self.assertTrue(verify_factory_metadata_tree(value, saved))

    def test_bytesio_and_stringio_metadata_are_quarantined(self):
        import io
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        for stream in (io.BytesIO(b"safe"), io.StringIO("safe")):
            with self.subTest(stream_type=type(stream).__name__):
                self.assertIsNone(freeze_factory_metadata_tree({"stream": stream}))
                stream.close()

    def test_simple_namespace_and_chainmap_are_quarantined(self):
        import collections
        import types
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        for holder in (types.SimpleNamespace(state="safe"),
                       collections.ChainMap({"state": "safe"})):
            with self.subTest(holder_type=type(holder).__name__):
                self.assertIsNone(freeze_factory_metadata_tree({"holder": holder}))

    def test_nested_userstring_is_quarantined(self):
        import collections
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        metadata = {"nested": [{"value": collections.UserString("safe")}]}
        self.assertIsNone(freeze_factory_metadata_tree(metadata))

    def test_first_factory_call_injecting_stream_fails_closed(self):
        import io
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        def tampered_factory(self):
            result = original(self)
            fn.pp_v126_stream = io.StringIO("redirected")
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v126_stream"):
                fn.pp_v126_stream.close()
                del fn.pp_v126_stream


class MutableRuntimeReferenceQuarantineV127Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_supported_exact_builtin_metadata_remains_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"nested": [{"value": "safe"}, bytearray(b"safe")]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_module_and_closure_cell_metadata_are_quarantined(self):
        import types
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        module = types.ModuleType("pp_v127_sample")
        def capture(value):
            return lambda: value
        cell = capture("safe").__closure__[0]
        self.assertIs(type(cell), types.CellType)
        self.assertIsNone(freeze_factory_metadata_tree({"module": module}))
        self.assertIsNone(freeze_factory_metadata_tree({"cell": cell}))

    def test_live_weak_reference_and_proxy_are_quarantined(self):
        import weakref
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class Target:
            pass
        target = Target()
        candidates = (weakref.ref(target), weakref.proxy(target))
        for value in candidates:
            with self.subTest(reference_type=type(value).__name__):
                self.assertIsNone(freeze_factory_metadata_tree({"ref": value}))

    def test_nested_callable_weak_proxy_is_quarantined(self):
        import weakref
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class CallableTarget:
            def __call__(self):
                return "safe"
        target = CallableTarget()
        value = weakref.proxy(target)
        self.assertIs(type(value), weakref.CallableProxyType)
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"callable_proxy": value}]}))

    def test_first_factory_call_injecting_module_fails_closed(self):
        import types
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        def tampered_factory(self):
            result = original(self)
            fn.pp_v127_module = types.ModuleType("forged_runtime")
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v127_module"):
                del fn.pp_v127_module


class ExecutionStateRuntimeQuarantineV128Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_builtin_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"nested": [{"value": "safe"}, bytearray(b"safe")]}
        frozen = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(frozen)
        self.assertTrue(verify_factory_metadata_tree(metadata, frozen))

    def test_active_frame_is_quarantined(self):
        import inspect
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        frame = inspect.currentframe()
        try:
            self.assertIsNotNone(frame)
            self.assertIsNone(freeze_factory_metadata_tree({"frame": frame}))
        finally:
            del frame

    def test_traceback_is_quarantined(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        try:
            raise ValueError("synthetic-v128")
        except ValueError as exc:
            self.assertIsNone(freeze_factory_metadata_tree(
                {"nested": [{"traceback": exc.__traceback__}]}))

    def test_generator_and_coroutine_are_quarantined(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        def generator():
            yield "safe"
        async def coroutine():
            return "safe"
        gen = generator()
        coro = coroutine()
        try:
            self.assertIsNone(freeze_factory_metadata_tree({"generator": gen}))
            self.assertIsNone(freeze_factory_metadata_tree(
                {"nested": [{"coroutine": coro}]}))
        finally:
            gen.close()
            coro.close()

    def test_async_generator_is_quarantined(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        async def generator():
            yield "safe"
        gen = generator()
        self.assertIsNone(freeze_factory_metadata_tree({"async_generator": gen}))

    def test_factory_probe_injecting_generator_fails_closed(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        def generator():
            yield "unsafe"
        gen = generator()
        def tampered_factory(self):
            result = original(self)
            fn.pp_v128_generator = gen
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v128_generator"):
                del fn.pp_v128_generator
            gen.close()


class BuiltinContainerSubclassQuarantineV129Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_container_metadata_remains_supported(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"nested": [("safe", 129), bytearray(b"safe")]}
        frozen = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(frozen)
        self.assertTrue(verify_factory_metadata_tree(metadata, frozen))

    def test_dict_and_list_subclasses_are_quarantined(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowDict(dict):
            pass
        class ShadowList(list):
            pass
        for value in (ShadowDict(state="safe"), ShadowList(["safe"])):
            with self.subTest(kind=type(value).__name__):
                self.assertIsNone(freeze_factory_metadata_tree({"value": value}))

    def test_tuple_and_bytearray_subclasses_are_quarantined(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowTuple(tuple):
            pass
        class ShadowBuffer(bytearray):
            pass
        for value in (ShadowTuple(("safe",)), ShadowBuffer(b"safe")):
            with self.subTest(kind=type(value).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [{"value": value}]}))

    def test_unordered_collection_subclasses_are_quarantined(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowSet(set):
            pass
        class ShadowFrozenSet(frozenset):
            pass
        for value in (ShadowSet(["safe"]), ShadowFrozenSet(["safe"])):
            with self.subTest(kind=type(value).__name__):
                self.assertIsNone(freeze_factory_metadata_tree({"value": value}))

    def test_deque_array_and_stream_subclasses_are_quarantined(self):
        import array
        import collections
        import io
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowDeque(collections.deque):
            pass
        class ShadowArray(array.array):
            pass
        class ShadowStream(io.StringIO):
            pass
        values = (ShadowDeque(["safe"]), ShadowArray("B", [1]),
                  ShadowStream("safe"))
        try:
            for value in values:
                with self.subTest(kind=type(value).__name__):
                    self.assertIsNone(freeze_factory_metadata_tree(
                        {"nested": [{"value": value}]}))
        finally:
            values[-1].close()

    def test_container_subclass_hooks_not_executed(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileList(list):
            def __iter__(self):
                raise AssertionError("iteration hook executed")
            def __eq__(self, other):
                raise AssertionError("equality hook executed")
        self.assertIsNone(freeze_factory_metadata_tree(
            {"value": HostileList(["safe"])}))

    def test_factory_probe_injecting_dict_subclass_fails_closed(self):
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        class ShadowDict(dict):
            pass
        def tampered_factory(self):
            result = original(self)
            fn.pp_v129_subclass = ShadowDict(state="forged")
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v129_subclass"):
                del fn.pp_v129_subclass


class ExceptionAndBoundMethodQuarantineV130Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_is_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [("safe", 130), {"result": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_exception_instance_is_quarantined(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        exc = ValueError("before")
        self.assertIsNone(freeze_factory_metadata_tree({"error": exc}))
        exc.args = ("after",)
        self.assertIsNone(freeze_factory_metadata_tree({"error": exc}))

    def test_nested_exception_with_traceback_is_quarantined(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        try:
            raise RuntimeError("v130")
        except RuntimeError as exc:
            self.assertIsNone(freeze_factory_metadata_tree(
                {"nested": [{"error": exc}]}))

    def test_custom_exception_subclass_rejected_without_hooks(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileError(Exception):
            def __getattribute__(self, key):
                raise AssertionError("exception attribute hook executed")
            def __str__(self):
                raise AssertionError("exception conversion executed")
        self.assertIsNone(freeze_factory_metadata_tree(
            {"exception": HostileError("safe")}))

    def test_python_bound_method_is_quarantined(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class MutableReceiver:
            def __init__(self):
                self.state = "before"
            def check(self):
                return self.state
        receiver = MutableReceiver()
        bound = receiver.check
        self.assertIsNone(freeze_factory_metadata_tree({"bound": bound}))
        receiver.state = "after"
        self.assertIsNone(freeze_factory_metadata_tree({"bound": bound}))

    def test_builtin_bound_method_is_quarantined(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        holder = []
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"method": holder.append}]}))

    def test_factory_probe_injecting_exception_fails_closed(self):
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        def tampered_factory(self):
            result = original(self)
            fn.pp_v130_exception = RuntimeError("forged")
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v130_exception"):
                del fn.pp_v130_exception


class ScalarSubclassMetadataQuarantineV131Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_scalar_metadata_remains_supported(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"values": ["safe", b"safe", 131, 0.125, True, None]}
        saved = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(saved)
        self.assertTrue(verify_factory_metadata_tree(metadata, saved))

    def test_string_subclass_with_mutable_state_is_rejected(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowString(str):
            pass
        value = ShadowString("safe")
        value.audit_state = "before"
        self.assertIsNone(freeze_factory_metadata_tree({"value": value}))
        value.audit_state = "after"
        self.assertIsNone(freeze_factory_metadata_tree({"value": value}))

    def test_bytes_subclass_is_rejected_when_nested(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowBytes(bytes):
            pass
        value = ShadowBytes(b"safe")
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"value": value}]}))

    def test_integer_subclass_is_rejected(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowInt(int):
            pass
        value = ShadowInt(131)
        value.flag = "mutable"
        self.assertIsNone(freeze_factory_metadata_tree({"value": value}))

    def test_float_subclass_is_rejected(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowFloat(float):
            pass
        value = ShadowFloat(1.25)
        value.flag = "mutable"
        self.assertIsNone(freeze_factory_metadata_tree({"value": value}))

    def test_hostile_scalar_subclass_hooks_are_not_invoked(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileString(str):
            def __eq__(self, other):
                raise AssertionError("comparison hook executed")
            def __str__(self):
                raise AssertionError("conversion hook executed")
            def __hash__(self):
                raise AssertionError("hash hook executed")
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [HostileString("safe")]}))

    def test_factory_probe_injecting_scalar_subclass_fails_closed(self):
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        class ShadowInt(int):
            pass
        def tampered_factory(self):
            result = original(self)
            fn.pp_v131_scalar = ShadowInt(131)
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v131_scalar"):
                del fn.pp_v131_scalar


class CallableAndContextQuarantineV132Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_remains_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [132, "safe", {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_partial_keyword_mutation_is_quarantined(self):
        import functools
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        def target(*, state):
            return state
        wrapped = functools.partial(target, state="before")
        self.assertIsNone(freeze_factory_metadata_tree({"partial": wrapped}))
        wrapped.keywords["state"] = "after"
        self.assertIsNone(freeze_factory_metadata_tree({"partial": wrapped}))

    def test_partial_subclass_is_quarantined(self):
        import functools
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowPartial(functools.partial):
            pass
        value = ShadowPartial(str, 132)
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"value": value}]}))

    def test_partialmethod_is_quarantined(self):
        import functools
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        value = functools.partialmethod(str.replace, "a", "b")
        self.assertIsNone(freeze_factory_metadata_tree({"partialmethod": value}))

    def test_context_and_contextvar_are_quarantined(self):
        import contextvars
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        context = contextvars.copy_context()
        variable = contextvars.ContextVar("v132_state")
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"context": context}]}))
        self.assertIsNone(freeze_factory_metadata_tree({"variable": variable}))

    def test_live_context_token_is_quarantined(self):
        import contextvars
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        variable = contextvars.ContextVar("v132_token")
        token = variable.set("safe")
        try:
            self.assertIsNone(freeze_factory_metadata_tree({"token": token}))
        finally:
            variable.reset(token)

    def test_factory_probe_injecting_partial_fails_closed(self):
        import functools
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        def tampered_factory(self):
            result = original(self)
            fn.pp_v132_partial = functools.partial(str, 132)
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v132_partial"):
                del fn.pp_v132_partial


class IteratorStateQuarantineV133Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"history": [("safe", 133), {"verified": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_list_and_tuple_iterator_rejected_before_and_after_next(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        for source in ([1, 2], (1, 2)):
            iterator = iter(source)
            self.assertIsNone(freeze_factory_metadata_tree({"iterator": iterator}))
            self.assertEqual(next(iterator), 1)
            self.assertIsNone(freeze_factory_metadata_tree({"iterator": iterator}))

    def test_dictionary_keys_values_and_set_iterators_rejected(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        values = (iter({"a": 1}), iter({"a": 1}.keys()),
                  iter({"a": 1}.values()), iter({1, 2}),
                  iter(frozenset((1, 2))))
        for iterator in values:
            with self.subTest(iterator_type=type(iterator).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [{"iterator": iterator}]}))

    def test_text_bytes_range_and_buffer_iterators_rejected(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        values = (iter("a"), iter(b"a"), iter(bytearray(b"a")),
                  iter(range(3)), iter(memoryview(b"a")))
        for iterator in values:
            with self.subTest(iterator_type=type(iterator).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"iterator": iterator}))

    def test_adaptor_iterators_rejected_without_consumption(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        touched = []
        def conversion(value):
            touched.append(value)
            return str(value)
        values = (enumerate(("a",)), zip(("a",), ("b",)),
                  map(conversion, ("a",)), filter(conversion, ("a",)),
                  reversed(("a",)))
        for iterator in values:
            with self.subTest(iterator_type=type(iterator).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [iterator]}))
        self.assertEqual(touched, [])

    def test_deque_and_callable_sentinel_iterators_rejected(self):
        import collections
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        calls = []
        def producer():
            calls.append("called")
            return "value"
        values = (iter(collections.deque(("a",))),
                  iter(producer, "stop"))
        for iterator in values:
            self.assertIsNone(freeze_factory_metadata_tree(
                {"iterator": iterator}))
        self.assertEqual(calls, [])

    def test_first_factory_probe_injecting_iterator_fails_closed(self):
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        iterator = iter([1, 2])
        def tampered_factory(self):
            result = original(self)
            fn.pp_v133_iterator = iterator
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v133_iterator"):
                del fn.pp_v133_iterator


class ItertoolsExecutionStateQuarantineV134Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_remains_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(134, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_counter_and_cycle_are_rejected_after_advancement(self):
        import itertools
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        for iterator in (itertools.count(), itertools.cycle((1, 2))):
            self.assertIsNone(freeze_factory_metadata_tree({"iterator": iterator}))
            next(iterator)
            self.assertIsNone(freeze_factory_metadata_tree({"iterator": iterator}))

    def test_chain_islice_and_repeat_rejected_nested(self):
        import itertools
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        candidates = (itertools.chain((1,), (2,)),
                      itertools.islice((1, 2), 1),
                      itertools.repeat("safe", 2))
        for iterator in candidates:
            with self.subTest(iterator_type=type(iterator).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [{"iterator": iterator}]}))

    def test_callback_iterators_are_rejected_without_invocation(self):
        import itertools
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        called = []
        def predicate(value):
            called.append(value)
            return True
        def combine(left, right):
            called.append((left, right))
            return left + right
        candidates = (
            itertools.dropwhile(predicate, (1, 2)),
            itertools.takewhile(predicate, (1, 2)),
            itertools.filterfalse(predicate, (1, 2)),
            itertools.accumulate((1, 2), combine),
            itertools.starmap(combine, ((1, 2),)),
            itertools.groupby((1, 2), key=predicate),
        )
        for iterator in candidates:
            self.assertIsNone(freeze_factory_metadata_tree(
                {"iterator": iterator}))
        self.assertEqual(called, [])

    def test_combinatoric_iterators_are_rejected(self):
        import itertools
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        candidates = (
            itertools.product((1, 2), repeat=2),
            itertools.permutations((1, 2)),
            itertools.combinations((1, 2), 1),
            itertools.combinations_with_replacement((1, 2), 1),
            itertools.zip_longest((1,), (2,)),
            itertools.pairwise((1, 2)),
            itertools.compress((1, 2), (1, 0)),
        )
        for iterator in candidates:
            with self.subTest(iterator_type=type(iterator).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [iterator]}))

    def test_tee_cursor_is_rejected_without_consumption(self):
        import itertools
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        called = []
        def producer():
            called.append("consumed")
            yield 1
        left, right = itertools.tee(producer())
        self.assertIsNone(freeze_factory_metadata_tree({"left": left}))
        self.assertIsNone(freeze_factory_metadata_tree({"right": right}))
        self.assertEqual(called, [])

    def test_factory_probe_injecting_count_fails_closed(self):
        import itertools
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        iterator = itertools.count()
        def tampered_factory(self):
            result = original(self)
            fn.pp_v134_iterator = iterator
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v134_iterator"):
                del fn.pp_v134_iterator


class DescriptorMetadataQuarantineV135Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(135, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_property_and_property_subclass_quarantined(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowProperty(property):
            pass
        def getter(obj):
            return "safe"
        for descriptor in (property(getter), ShadowProperty(getter)):
            with self.subTest(kind=type(descriptor).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [{"descriptor": descriptor}]}))

    def test_staticmethod_and_classmethod_quarantined(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        def target(*args):
            return args
        for descriptor in (staticmethod(target), classmethod(target)):
            with self.subTest(kind=type(descriptor).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"descriptor": descriptor}))

    def test_cached_property_rejected_without_getter_execution(self):
        import functools
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        calls = []
        def getter(obj):
            calls.append("called")
            return 135
        descriptor = functools.cached_property(getter)
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [descriptor]}))
        self.assertEqual(calls, [])

    def test_singledispatchmethod_rejected_without_dispatch(self):
        import functools
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        calls = []
        def target(self, arg):
            calls.append(arg)
            return arg
        descriptor = functools.singledispatchmethod(target)
        self.assertIsNone(freeze_factory_metadata_tree(
            {"descriptor": descriptor}))
        self.assertEqual(calls, [])

    def test_builtin_descriptors_quarantined(self):
        import types
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class Slotted:
            __slots__ = ("value",)
        candidates = (
            (str.upper, types.MethodDescriptorType),
            (object.__str__, types.WrapperDescriptorType),
            (Slotted.value, types.MemberDescriptorType),
            (int.real, types.GetSetDescriptorType),
        )
        for descriptor, expected_type in candidates:
            with self.subTest(kind=expected_type.__name__):
                self.assertIs(type(descriptor), expected_type)
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [{"descriptor": descriptor}]}))

    def test_factory_probe_injecting_property_fails_closed(self):
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        descriptor = property(lambda obj: "forged")
        def tampered_factory(self):
            result = original(self)
            fn.pp_v135_descriptor = descriptor
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v135_descriptor"):
                del fn.pp_v135_descriptor


class WeakLifecycleMetadataQuarantineV136Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(136, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_weak_key_dictionary_rejected(self):
        import weakref
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        holder = weakref.WeakKeyDictionary()
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"weak_keys": holder}]}))

    def test_weak_value_dictionary_rejected(self):
        import weakref
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        holder = weakref.WeakValueDictionary()
        self.assertIsNone(freeze_factory_metadata_tree(
            {"weak_values": holder}))

    def test_weak_set_and_subclass_rejected(self):
        import weakref
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowWeakSet(weakref.WeakSet):
            pass
        for holder in (weakref.WeakSet(), ShadowWeakSet()):
            with self.subTest(kind=type(holder).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [holder]}))

    def test_weak_method_rejected_before_target_collection(self):
        import weakref
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class Target:
            def check(self):
                return "safe"
        target = Target()
        bound = weakref.WeakMethod(target.check)
        self.assertIsNone(freeze_factory_metadata_tree({"weak_method": bound}))
        self.assertIsNotNone(bound())

    def test_finalizer_rejected_without_callback_execution(self):
        import weakref
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class Target:
            pass
        callback_calls = []
        target = Target()
        finalizer = weakref.finalize(target, callback_calls.append, "called")
        try:
            self.assertIsNone(freeze_factory_metadata_tree(
                {"nested": [{"finalizer": finalizer}]}))
            self.assertEqual(callback_calls, [])
        finally:
            finalizer.detach()

    def test_factory_probe_injecting_weak_collection_fails_closed(self):
        import weakref
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        holder = weakref.WeakValueDictionary()
        def tampered_factory(self):
            result = original(self)
            fn.pp_v136_weak_values = holder
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v136_weak_values"):
                del fn.pp_v136_weak_values


class IOResourceMetadataQuarantineV137Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(137, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_raw_file_io_is_rejected(self):
        import io
        from tempfile import TemporaryFile
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        with TemporaryFile(mode="w+b") as handle:
            self.assertIs(type(handle), io.BufferedRandom)
            self.assertIsNone(freeze_factory_metadata_tree({"handle": handle}))

    def test_text_file_io_is_rejected_when_nested(self):
        from tempfile import TemporaryFile
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        with TemporaryFile(mode="w+t", encoding="utf-8") as handle:
            self.assertIsNone(freeze_factory_metadata_tree(
                {"nested": [{"text_stream": handle}]}))

    def test_buffered_reader_and_writer_are_rejected(self):
        import io
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        reader = io.BufferedReader(io.BytesIO(b"safe"))
        writer = io.BufferedWriter(io.BytesIO())
        try:
            self.assertIsNone(freeze_factory_metadata_tree({"reader": reader}))
            self.assertIsNone(freeze_factory_metadata_tree({"writer": writer}))
        finally:
            reader.close()
            writer.close()

    def test_custom_iobase_subclass_rejected_without_hooks(self):
        import io
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileIO(io.IOBase):
            def readable(self):
                raise AssertionError("readable hook executed")
            def read(self, *args):
                raise AssertionError("read hook executed")
            def __iter__(self):
                raise AssertionError("iterator hook executed")
        stream = HostileIO()
        try:
            self.assertIsNone(freeze_factory_metadata_tree(
                {"nested": [stream]}))
        finally:
            stream.close()

    def test_io_state_changes_do_not_bypass_quarantine(self):
        import io
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        stream = io.BytesIO(b"before")
        try:
            self.assertIsNone(freeze_factory_metadata_tree({"stream": stream}))
            stream.seek(0)
            stream.write(b"after!")
            self.assertIsNone(freeze_factory_metadata_tree({"stream": stream}))
        finally:
            stream.close()
        self.assertIsNone(freeze_factory_metadata_tree({"stream": stream}))

    def test_factory_probe_injecting_buffered_io_fails_closed(self):
        import io
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        handle = io.BufferedReader(io.BytesIO(b"forged"))
        def tampered_factory(self):
            result = original(self)
            fn.pp_v137_io = handle
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v137_io"):
                del fn.pp_v137_io
            handle.close()


class SynchronizationStateQuarantineV138Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(138, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_lock_rejected_before_and_during_acquisition(self):
        import threading
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        lock = threading.Lock()
        self.assertIsNone(freeze_factory_metadata_tree({"lock": lock}))
        self.assertTrue(lock.acquire(blocking=False))
        try:
            self.assertIsNone(freeze_factory_metadata_tree({"lock": lock}))
        finally:
            lock.release()

    def test_rlock_rejected_when_nested(self):
        import threading
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        lock = threading.RLock()
        with lock:
            self.assertIsNone(freeze_factory_metadata_tree(
                {"nested": [{"rlock": lock}]}))

    def test_event_rejected_before_and_after_signal(self):
        import threading
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        event = threading.Event()
        self.assertIsNone(freeze_factory_metadata_tree({"event": event}))
        event.set()
        self.assertIsNone(freeze_factory_metadata_tree({"event": event}))

    def test_condition_and_semaphores_rejected(self):
        import threading
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        candidates = (threading.Condition(), threading.Semaphore(2),
                      threading.BoundedSemaphore(2))
        for value in candidates:
            with self.subTest(kind=type(value).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [{"primitive": value}]}))

    def test_barrier_and_subclass_rejected_without_wait(self):
        import threading
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowEvent(threading.Event):
            def wait(self, *args, **kwargs):
                raise AssertionError("wait invoked")
            def is_set(self):
                raise AssertionError("is_set invoked")
        barrier = threading.Barrier(2)
        event = ShadowEvent()
        self.assertIsNone(freeze_factory_metadata_tree({"barrier": barrier}))
        self.assertIsNone(freeze_factory_metadata_tree({"event": event}))

    def test_factory_probe_injecting_event_fails_closed(self):
        import threading
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        event = threading.Event()
        def tampered_factory(self):
            result = original(self)
            fn.pp_v138_event = event
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v138_event"):
                del fn.pp_v138_event


class AsyncSynchronizationStateQuarantineV139Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(139, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_async_lock_is_quarantined_without_acquisition(self):
        import asyncio
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        lock = asyncio.Lock()
        self.assertFalse(lock.locked())
        self.assertIsNone(freeze_factory_metadata_tree({"lock": lock}))
        self.assertFalse(lock.locked())

    def test_async_event_rejected_before_and_after_set(self):
        import asyncio
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        event = asyncio.Event()
        self.assertIsNone(freeze_factory_metadata_tree({"event": event}))
        event.set()
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"event": event}]}))

    def test_async_condition_semaphores_and_barrier_rejected(self):
        import asyncio
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        candidates = (asyncio.Condition(), asyncio.Semaphore(2),
                      asyncio.BoundedSemaphore(2), asyncio.Barrier(2))
        for value in candidates:
            with self.subTest(kind=type(value).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [{"primitive": value}]}))

    def test_async_queue_variants_rejected_before_and_after_put(self):
        import asyncio
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        for queue_type in (asyncio.Queue, asyncio.PriorityQueue,
                           asyncio.LifoQueue):
            queue = queue_type()
            with self.subTest(kind=queue_type.__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"queue": queue}))
                queue.put_nowait(139)
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"queue": queue}))
                self.assertEqual(queue.qsize(), 1)

    def test_subclasses_are_quarantined_without_custom_hooks(self):
        import asyncio
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileQueue(asyncio.Queue):
            def get_nowait(self):
                raise AssertionError("queue hook executed")
            def __repr__(self):
                raise AssertionError("repr hook executed")
        queue = HostileQueue()
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [queue]}))

    def test_factory_probe_injecting_async_event_fails_closed(self):
        import asyncio
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        event = asyncio.Event()
        def tampered_factory(self):
            result = original(self)
            fn.pp_v139_async_event = event
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v139_async_event"):
                del fn.pp_v139_async_event


class FutureAndTaskStateQuarantineV140Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(140, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_async_future_rejected_before_and_after_completion(self):
        import asyncio
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        async def verify():
            future = asyncio.get_running_loop().create_future()
            self.assertIsNone(freeze_factory_metadata_tree({"future": future}))
            self.assertFalse(future.done())
            future.set_result("complete")
            self.assertIsNone(freeze_factory_metadata_tree({"future": future}))
        asyncio.run(verify())

    def test_async_task_rejected_without_execution_by_snapshot(self):
        import asyncio
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        executed = []
        async def worker():
            executed.append("executed")
            return "complete"
        async def verify():
            task = asyncio.create_task(worker())
            self.assertIsNone(freeze_factory_metadata_tree(
                {"nested": [{"task": task}]}))
            self.assertEqual(executed, [])
            self.assertEqual(await task, "complete")
            self.assertIsNone(freeze_factory_metadata_tree({"task": task}))
        asyncio.run(verify())

    def test_concurrent_future_rejected_before_and_after_result(self):
        import concurrent.futures
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        future = concurrent.futures.Future()
        self.assertIsNone(freeze_factory_metadata_tree({"future": future}))
        self.assertFalse(future.done())
        future.set_result("complete")
        self.assertIsNone(freeze_factory_metadata_tree({"future": future}))

    def test_cancelled_future_and_future_subclass_rejected(self):
        import concurrent.futures
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowFuture(concurrent.futures.Future):
            pass
        for future in (concurrent.futures.Future(), ShadowFuture()):
            self.assertTrue(future.cancel())
            self.assertIsNone(freeze_factory_metadata_tree(
                {"nested": [future]}))

    def test_hostile_future_hooks_are_not_invoked(self):
        import concurrent.futures
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileFuture(concurrent.futures.Future):
            def done(self):
                raise AssertionError("done hook executed")
            def result(self, *args, **kwargs):
                raise AssertionError("result hook executed")
            def __repr__(self):
                raise AssertionError("repr hook executed")
        future = HostileFuture()
        self.assertIsNone(freeze_factory_metadata_tree({"future": future}))

    def test_factory_probe_injecting_future_fails_closed(self):
        import concurrent.futures
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        future = concurrent.futures.Future()
        def tampered_factory(self):
            result = original(self)
            fn.pp_v140_future = future
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v140_future"):
                del fn.pp_v140_future


class MutableStdlibSubclassClosureV141Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_remains_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(141, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_defaultdict_ordereddict_and_counter_subclasses_rejected(self):
        import collections
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowDefaultDict(collections.defaultdict):
            pass
        class ShadowOrderedDict(collections.OrderedDict):
            pass
        class ShadowCounter(collections.Counter):
            pass
        values = (ShadowDefaultDict(list), ShadowOrderedDict(), ShadowCounter())
        for value in values:
            with self.subTest(kind=type(value).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [{"value": value}]}))

    def test_user_collection_subclasses_rejected(self):
        import collections
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowUserDict(collections.UserDict):
            pass
        class ShadowUserList(collections.UserList):
            pass
        class ShadowChainMap(collections.ChainMap):
            pass
        class ShadowUserString(collections.UserString):
            pass
        values = (ShadowUserDict(), ShadowUserList(),
                  ShadowChainMap({}), ShadowUserString("safe"))
        for value in values:
            with self.subTest(kind=type(value).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"value": value}))

    def test_module_and_namespace_subclasses_rejected(self):
        import types
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowModule(types.ModuleType):
            pass
        class ShadowNamespace(types.SimpleNamespace):
            pass
        for value in (ShadowModule("v141"), ShadowNamespace(state="safe")):
            with self.subTest(kind=type(value).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [value]}))

    def test_weak_reference_subclass_rejected(self):
        import weakref
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class Target:
            pass
        class ShadowRef(weakref.ref):
            pass
        target = Target()
        value = ShadowRef(target)
        self.assertIsNone(freeze_factory_metadata_tree({"value": value}))
        self.assertIs(value(), target)

    def test_hostile_userlist_hooks_are_not_invoked(self):
        import collections
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileList(collections.UserList):
            def __iter__(self):
                raise AssertionError("iteration hook executed")
            def __eq__(self, other):
                raise AssertionError("equality hook executed")
            def __repr__(self):
                raise AssertionError("representation hook executed")
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [HostileList(["safe"])]}))

    def test_factory_probe_injecting_module_subclass_fails_closed(self):
        import types
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        class ShadowModule(types.ModuleType):
            pass
        payload = ShadowModule("v141_forged")
        def tampered_factory(self):
            result = original(self)
            fn.pp_v141_module = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v141_module"):
                del fn.pp_v141_module


class ThreadExecutorRuntimeQuarantineV142Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(142, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_thread_rejected_without_starting(self):
        import threading
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        worker = threading.Thread(target=lambda: None)
        self.assertFalse(worker.is_alive())
        self.assertIsNone(freeze_factory_metadata_tree({"thread": worker}))
        self.assertFalse(worker.is_alive())

    def test_timer_and_thread_subclasses_are_rejected(self):
        import threading
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowThread(threading.Thread):
            pass
        for worker in (threading.Timer(60, lambda: None), ShadowThread()):
            with self.subTest(kind=type(worker).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [{"thread": worker}]}))

    def test_thread_local_mutation_and_subclass_rejected(self):
        import threading
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowLocal(threading.local):
            pass
        for value in (threading.local(), ShadowLocal()):
            value.state = "before"
            self.assertIsNone(freeze_factory_metadata_tree({"local": value}))
            value.state = "after"
            self.assertIsNone(freeze_factory_metadata_tree({"local": value}))

    def test_executor_and_subclass_rejected_without_submitting_work(self):
        import concurrent.futures
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowExecutor(concurrent.futures.Executor):
            pass
        for value in (concurrent.futures.Executor(), ShadowExecutor()):
            self.assertIsNone(freeze_factory_metadata_tree(
                {"nested": [value]}))

    def test_thread_pool_executor_rejected_before_and_after_shutdown(self):
        import concurrent.futures
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        try:
            self.assertIsNone(freeze_factory_metadata_tree(
                {"executor": executor}))
        finally:
            executor.shutdown(wait=True)
        self.assertIsNone(freeze_factory_metadata_tree(
            {"executor": executor}))

    def test_factory_probe_injecting_thread_local_fails_closed(self):
        import threading
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = threading.local()
        def tampered_factory(self):
            result = original(self)
            fn.pp_v142_local = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v142_local"):
                del fn.pp_v142_local


class ThreadSafeQueueStateQuarantineV143Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(143, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_queue_rejected_before_and_after_enqueue(self):
        import queue
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        pending = queue.Queue()
        self.assertIsNone(freeze_factory_metadata_tree({"queue": pending}))
        pending.put_nowait(143)
        self.assertIsNone(freeze_factory_metadata_tree({"queue": pending}))
        self.assertEqual(pending.get_nowait(), 143)
        pending.task_done()

    def test_simple_queue_rejected_before_and_after_enqueue(self):
        import queue
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        pending = queue.SimpleQueue()
        self.assertIsNone(freeze_factory_metadata_tree({"queue": pending}))
        pending.put(143)
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"queue": pending}]}))
        self.assertEqual(pending.get_nowait(), 143)

    def test_priority_and_lifo_queue_rejected(self):
        import queue
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        for kind in (queue.PriorityQueue, queue.LifoQueue):
            pending = kind()
            with self.subTest(kind=kind.__name__):
                self.assertIsNone(freeze_factory_metadata_tree({"queue": pending}))
                pending.put_nowait(143)
                self.assertIsNone(freeze_factory_metadata_tree({"queue": pending}))
                self.assertEqual(pending.get_nowait(), 143)
                pending.task_done()

    def test_queue_subclasses_rejected_without_overridden_hooks(self):
        import queue
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileQueue(queue.Queue):
            def qsize(self):
                raise AssertionError("qsize invoked")
            def get(self, *args, **kwargs):
                raise AssertionError("get invoked")
            def __repr__(self):
                raise AssertionError("repr invoked")
        pending = HostileQueue()
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"queue": pending}]}))

    def test_queue_quarantine_does_not_change_item_or_task_state(self):
        import queue
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        pending = queue.Queue()
        pending.put_nowait("safe")
        before_items = pending.qsize()
        before_tasks = pending.unfinished_tasks
        self.assertIsNone(freeze_factory_metadata_tree({"queue": pending}))
        self.assertEqual(pending.qsize(), before_items)
        self.assertEqual(pending.unfinished_tasks, before_tasks)
        pending.get_nowait()
        pending.task_done()

    def test_factory_probe_injecting_queue_fails_closed(self):
        import queue
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = queue.SimpleQueue()
        def tampered_factory(self):
            result = original(self)
            fn.pp_v143_queue = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v143_queue"):
                del fn.pp_v143_queue


class LoggingRuntimeStateQuarantineV144Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(144, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_logger_rejected_before_and_after_level_change(self):
        import logging
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        logger = logging.Logger("v144", level=logging.WARNING)
        self.assertIsNone(freeze_factory_metadata_tree({"logger": logger}))
        logger.setLevel(logging.DEBUG)
        self.assertIsNone(freeze_factory_metadata_tree({"logger": logger}))

    def test_handler_rejected_without_emitting_logs(self):
        import logging
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileHandler(logging.Handler):
            def emit(self, record):
                raise AssertionError("emit hook executed")
        handler = HostileHandler()
        try:
            self.assertIsNone(freeze_factory_metadata_tree(
                {"nested": [{"handler": handler}]}))
        finally:
            handler.close()

    def test_filter_and_filter_subclass_rejected(self):
        import logging
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileFilter(logging.Filter):
            def filter(self, record):
                raise AssertionError("filter hook executed")
        for value in (logging.Filter("v144"), HostileFilter("v144")):
            with self.subTest(kind=type(value).__name__):
                self.assertIsNone(freeze_factory_metadata_tree({"value": value}))

    def test_record_rejected_before_and_after_message_mutation(self):
        import logging
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        record = logging.LogRecord("v144", logging.INFO, "safe.py", 1,
                                   "before", (), None)
        self.assertIsNone(freeze_factory_metadata_tree({"record": record}))
        record.msg = "after"
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"record": record}]}))

    def test_formatter_subclass_rejected_without_formatting(self):
        import logging
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileFormatter(logging.Formatter):
            def format(self, record):
                raise AssertionError("format hook executed")
        for value in (logging.Formatter("%(message)s"), HostileFormatter()):
            with self.subTest(kind=type(value).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"formatter": value}))

    def test_factory_probe_injecting_logger_fails_closed(self):
        import logging
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = logging.Logger("v144_injected")
        def tampered_factory(self):
            result = original(self)
            fn.pp_v144_logger = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v144_logger"):
                del fn.pp_v144_logger


class NetworkRuntimeStateQuarantineV145Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(145, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_unconnected_socket_rejected_before_and_after_close(self):
        import socket
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        resource = socket.socket()
        try:
            self.assertIsNone(freeze_factory_metadata_tree({"socket": resource}))
        finally:
            resource.close()
        self.assertIsNone(freeze_factory_metadata_tree({"socket": resource}))

    def test_socket_subclass_rejected_without_network_hooks(self):
        import socket
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileSocket(socket.socket):
            def connect(self, *args, **kwargs):
                raise AssertionError("connect hook executed")
            def send(self, *args, **kwargs):
                raise AssertionError("send hook executed")
            def __repr__(self):
                raise AssertionError("representation hook executed")
        resource = HostileSocket()
        try:
            self.assertIsNone(freeze_factory_metadata_tree(
                {"nested": [{"socket": resource}]}))
        finally:
            resource.close()

    def test_default_selector_rejected_without_select(self):
        import selectors
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        selector = selectors.DefaultSelector()
        try:
            self.assertIsNone(freeze_factory_metadata_tree(
                {"nested": [{"selector": selector}]}))
        finally:
            selector.close()

    def test_selector_subclass_rejected_without_registration_hooks(self):
        import selectors
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileSelector(selectors.SelectSelector):
            def select(self, *args, **kwargs):
                raise AssertionError("select hook executed")
            def register(self, *args, **kwargs):
                raise AssertionError("register hook executed")
        selector = HostileSelector()
        try:
            self.assertIsNone(freeze_factory_metadata_tree(
                {"selector": selector}))
        finally:
            selector.close()

    def test_tls_context_and_subclass_rejected_without_handshake(self):
        import ssl
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowTLS(ssl.SSLContext):
            pass
        for context_type in (ssl.SSLContext, ShadowTLS):
            context = context_type(ssl.PROTOCOL_TLS_CLIENT)
            with self.subTest(kind=context_type.__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [{"tls": context}]}))
                context.check_hostname = False
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"tls": context}))

    def test_factory_probe_injecting_socket_fails_closed(self):
        import socket
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        resource = socket.socket()
        def tampered_factory(self):
            result = original(self)
            fn.pp_v145_socket = resource
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v145_socket"):
                del fn.pp_v145_socket
            resource.close()


class ProcessLifecycleStateQuarantineV146Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(146, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_unstarted_multiprocessing_process_rejected(self):
        import multiprocessing
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        process = multiprocessing.Process(target=lambda: None)
        self.assertIsNone(process.pid)
        self.assertIsNone(freeze_factory_metadata_tree({"process": process}))
        self.assertIsNone(process.pid)

    def test_process_subclass_rejected_without_lifecycle_hooks(self):
        import multiprocessing
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileProcess(multiprocessing.Process):
            def start(self):
                raise AssertionError("start hook executed")
            def join(self, *args, **kwargs):
                raise AssertionError("join hook executed")
            def is_alive(self):
                raise AssertionError("status hook executed")
        process = HostileProcess()
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"process": process}]}))

    def test_spawn_context_process_rejected_without_spawn(self):
        import multiprocessing
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        process = multiprocessing.get_context("spawn").Process()
        self.assertIsNone(freeze_factory_metadata_tree({"process": process}))
        self.assertIsNone(process.pid)

    def test_inert_subprocess_subclass_rejected_without_launch(self):
        import subprocess
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class InertPopen(subprocess.Popen):
            def __init__(self):
                self.returncode = None
            def __del__(self):
                pass
            def poll(self):
                raise AssertionError("poll hook executed")
            def wait(self, *args, **kwargs):
                raise AssertionError("wait hook executed")
        process = InertPopen()
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"subprocess": process}]}))

    def test_subprocess_exit_state_mutation_still_rejected(self):
        import subprocess
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class InertPopen(subprocess.Popen):
            def __init__(self):
                self.returncode = None
            def __del__(self):
                pass
        process = InertPopen()
        self.assertIsNone(freeze_factory_metadata_tree({"process": process}))
        process.returncode = 0
        self.assertIsNone(freeze_factory_metadata_tree({"process": process}))

    def test_factory_probe_injecting_process_fails_closed(self):
        import multiprocessing
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = multiprocessing.Process()
        def tampered_factory(self):
            result = original(self)
            fn.pp_v146_process = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v146_process"):
                del fn.pp_v146_process


class MockObjectStateQuarantineV147Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(147, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_mock_rejected_before_and_after_call_history_change(self):
        from unittest.mock import Mock
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        payload = Mock()
        self.assertIsNone(freeze_factory_metadata_tree({"mock": payload}))
        payload("invoked")
        self.assertEqual(payload.call_count, 1)
        self.assertIsNone(freeze_factory_metadata_tree({"mock": payload}))
        self.assertEqual(payload.call_count, 1)

    def test_magic_and_noncallable_mock_subclasses_rejected(self):
        from unittest.mock import MagicMock, NonCallableMock, NonCallableMagicMock
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        for kind in (MagicMock, NonCallableMock, NonCallableMagicMock):
            with self.subTest(kind=kind.__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [{"mock": kind()}]}))

    def test_async_mock_rejected_without_running_a_coroutine(self):
        from unittest.mock import AsyncMock
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        payload = AsyncMock()
        self.assertIsNone(freeze_factory_metadata_tree({"mock": payload}))
        self.assertEqual(payload.await_count, 0)
        self.assertEqual(payload.call_count, 0)

    def test_property_mock_rejected_without_descriptor_access(self):
        from unittest.mock import PropertyMock
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        payload = PropertyMock(side_effect=AssertionError("descriptor executed"))
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"property": payload}]}))
        self.assertEqual(payload.call_count, 0)

    def test_hostile_mock_subclass_hooks_not_executed(self):
        from unittest.mock import Mock
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileMock(Mock):
            def __repr__(self):
                raise AssertionError("representation hook executed")
            def __call__(self, *args, **kwargs):
                raise AssertionError("call hook executed")
        payload = HostileMock()
        self.assertIsNone(freeze_factory_metadata_tree({"mock": payload}))

    def test_factory_probe_injecting_mock_fails_closed(self):
        from unittest.mock import Mock
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = Mock()
        def tampered_factory(self):
            result = original(self)
            fn.pp_v147_mock = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v147_mock"):
                del fn.pp_v147_mock


class RandomGeneratorStateQuarantineV148Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(148, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_random_rejected_before_and_after_state_advance(self):
        import random
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        rng = random.Random(148)
        self.assertIsNone(freeze_factory_metadata_tree({"random": rng}))
        before = rng.getstate()
        rng.random()
        self.assertNotEqual(before, rng.getstate())
        self.assertIsNone(freeze_factory_metadata_tree({"random": rng}))

    def test_nested_random_rejected_without_state_advance(self):
        import random
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        rng = random.Random(148)
        before = rng.getstate()
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"rng": rng}]}))
        self.assertEqual(before, rng.getstate())

    def test_random_subclass_rejected_after_attribute_mutation(self):
        import random
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowRandom(random.Random):
            pass
        rng = ShadowRandom(148)
        rng.metadata = "before"
        self.assertIsNone(freeze_factory_metadata_tree({"rng": rng}))
        rng.metadata = "after"
        self.assertIsNone(freeze_factory_metadata_tree({"rng": rng}))

    def test_system_random_rejected_without_entropy_use(self):
        import random
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        rng = random.SystemRandom()
        self.assertIsNone(freeze_factory_metadata_tree({"random": rng}))

    def test_hostile_random_hooks_are_not_invoked(self):
        import random
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileRandom(random.Random):
            def getstate(self):
                raise AssertionError("state inspection hook executed")
            def random(self):
                raise AssertionError("random hook executed")
            def __repr__(self):
                raise AssertionError("representation hook executed")
        rng = HostileRandom(148)
        self.assertIsNone(freeze_factory_metadata_tree({"rng": rng}))

    def test_factory_probe_injecting_random_fails_closed(self):
        import random
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = random.Random(148)
        def tampered_factory(self):
            result = original(self)
            fn.pp_v148_random = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v148_random"):
                del fn.pp_v148_random


class DatabaseResourceStateQuarantineV149Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_remains_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(149, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_connection_rejected_before_and_after_transaction(self):
        import sqlite3
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        connection = sqlite3.connect(":memory:")
        try:
            self.assertIsNone(freeze_factory_metadata_tree({"connection": connection}))
            connection.execute("CREATE TABLE sample (value TEXT)")
            connection.execute("INSERT INTO sample VALUES ('safe')")
            self.assertIsNone(freeze_factory_metadata_tree({"connection": connection}))
            connection.rollback()
        finally:
            connection.close()
        self.assertIsNone(freeze_factory_metadata_tree({"connection": connection}))

    def test_cursor_rejected_before_and_after_fetch(self):
        import sqlite3
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        connection = sqlite3.connect(":memory:")
        try:
            cursor = connection.execute("SELECT 149")
            self.assertIsNone(freeze_factory_metadata_tree(
                {"nested": [{"cursor": cursor}]}))
            self.assertEqual(cursor.fetchone(), (149,))
            self.assertIsNone(freeze_factory_metadata_tree({"cursor": cursor}))
            cursor.close()
        finally:
            connection.close()

    def test_connection_subclass_rejected_without_overridden_hooks(self):
        import sqlite3
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileConnection(sqlite3.Connection):
            def execute(self, *args, **kwargs):
                raise AssertionError("execute hook invoked")
            def __repr__(self):
                raise AssertionError("repr hook invoked")
        connection = sqlite3.connect(":memory:", factory=HostileConnection)
        try:
            self.assertIsNone(freeze_factory_metadata_tree(
                {"nested": [{"connection": connection}]}))
        finally:
            connection.close()

    def test_cursor_subclass_rejected_without_fetching(self):
        import sqlite3
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileCursor(sqlite3.Cursor):
            def fetchone(self):
                raise AssertionError("fetch hook invoked")
            def execute(self, *args, **kwargs):
                raise AssertionError("execute hook invoked")
        connection = sqlite3.connect(":memory:")
        try:
            cursor = connection.cursor(factory=HostileCursor)
            self.assertIsNone(freeze_factory_metadata_tree({"cursor": cursor}))
            cursor.close()
        finally:
            connection.close()

    def test_blob_handle_rejected_without_reading(self):
        import sqlite3
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        connection = sqlite3.connect(":memory:")
        try:
            connection.execute("CREATE TABLE sample (value BLOB)")
            rowid = connection.execute(
                "INSERT INTO sample VALUES (zeroblob(4))").lastrowid
            with connection.blobopen("sample", "value", rowid) as blob:
                before = blob.tell()
                self.assertIsNone(freeze_factory_metadata_tree({"blob": blob}))
                self.assertEqual(blob.tell(), before)
        finally:
            connection.close()

    def test_factory_probe_injecting_sqlite_connection_fails_closed(self):
        import sqlite3
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = sqlite3.connect(":memory:")
        def tampered_factory(self):
            result = original(self)
            fn.pp_v149_connection = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v149_connection"):
                del fn.pp_v149_connection
            payload.close()


class ArchiveHandleStateQuarantineV150Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(150, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_zipfile_rejected_before_and_after_member_write(self):
        import io
        import zipfile
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, mode="w") as archive:
            self.assertIsNone(freeze_factory_metadata_tree({"zip": archive}))
            archive.writestr("safe.txt", "safe")
            self.assertIsNone(freeze_factory_metadata_tree(
                {"nested": [{"zip": archive}]}))
        self.assertIsNone(freeze_factory_metadata_tree({"zip": archive}))

    def test_tarfile_rejected_before_and_after_member_write(self):
        import io
        import tarfile
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            self.assertIsNone(freeze_factory_metadata_tree({"tar": archive}))
            item = tarfile.TarInfo(name="safe.txt")
            item.size = 4
            archive.addfile(item, io.BytesIO(b"safe"))
            self.assertIsNone(freeze_factory_metadata_tree(
                {"nested": [{"tar": archive}]}))
        self.assertIsNone(freeze_factory_metadata_tree({"tar": archive}))

    def test_zipfile_subclass_rejected_without_member_hooks(self):
        import io
        import zipfile
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileZip(zipfile.ZipFile):
            def namelist(self):
                raise AssertionError("namelist hook invoked")
            def read(self, *args, **kwargs):
                raise AssertionError("read hook invoked")
            def __repr__(self):
                raise AssertionError("repr hook invoked")
        with HostileZip(io.BytesIO(), mode="w") as archive:
            self.assertIsNone(freeze_factory_metadata_tree({"zip": archive}))

    def test_tarfile_subclass_rejected_without_member_hooks(self):
        import io
        import tarfile
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileTar(tarfile.TarFile):
            def getmembers(self):
                raise AssertionError("getmembers hook invoked")
            def extractall(self, *args, **kwargs):
                raise AssertionError("extract hook invoked")
            def __repr__(self):
                raise AssertionError("repr hook invoked")
        with HostileTar(fileobj=io.BytesIO(), mode="w") as archive:
            self.assertIsNone(freeze_factory_metadata_tree(
                {"nested": [{"tar": archive}]}))

    def test_archive_quarantine_does_not_change_archive_index(self):
        import io
        import zipfile
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        with zipfile.ZipFile(io.BytesIO(), mode="w") as archive:
            archive.writestr("safe.txt", "safe")
            before = len(archive.filelist)
            self.assertIsNone(freeze_factory_metadata_tree({"zip": archive}))
            self.assertEqual(len(archive.filelist), before)

    def test_factory_probe_injecting_zipfile_fails_closed(self):
        import io
        import zipfile
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = zipfile.ZipFile(io.BytesIO(), mode="w")
        def tampered_factory(self):
            result = original(self)
            fn.pp_v150_zip = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v150_zip"):
                del fn.pp_v150_zip
            payload.close()


class MIMEMessageStateQuarantineV151Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(151, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_message_rejected_before_and_after_header_mutation(self):
        from email.message import Message
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        message = Message()
        self.assertIsNone(freeze_factory_metadata_tree({"message": message}))
        message["X-Status"] = "changed"
        self.assertIsNone(freeze_factory_metadata_tree({"message": message}))

    def test_email_message_rejected_before_and_after_payload_change(self):
        from email.message import EmailMessage
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        message = EmailMessage()
        self.assertIsNone(freeze_factory_metadata_tree({"message": message}))
        message.set_content("Changed payload")
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"message": message}]}))

    def test_mime_multipart_and_mime_text_rejected(self):
        from email.mime.multipart import MIMEMultipart
        from email.mime.text import MIMEText
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        for message in (MIMEMultipart(), MIMEText("safe")):
            with self.subTest(kind=type(message).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [{"message": message}]}))

    def test_message_subclass_rejected_without_instance_hooks(self):
        from email.message import Message
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileMessage(Message):
            def __getitem__(self, key):
                raise AssertionError("header access hook executed")
            def as_string(self, *args, **kwargs):
                raise AssertionError("serialization hook executed")
            def __repr__(self):
                raise AssertionError("representation hook executed")
        message = HostileMessage()
        self.assertIsNone(freeze_factory_metadata_tree({"message": message}))

    def test_quarantine_does_not_change_headers_or_payload(self):
        from email.message import EmailMessage
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        message = EmailMessage()
        message["X-Status"] = "safe"
        message.set_content("safe content")
        before_headers = list(message.items())
        before_payload = message.get_payload()
        self.assertIsNone(freeze_factory_metadata_tree({"message": message}))
        self.assertEqual(list(message.items()), before_headers)
        self.assertEqual(message.get_payload(), before_payload)

    def test_factory_probe_injecting_email_message_fails_closed(self):
        from email.message import EmailMessage
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = EmailMessage()
        def tampered_factory(self):
            result = original(self)
            fn.pp_v151_email_message = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v151_email_message"):
                del fn.pp_v151_email_message


class ConfigurationStateQuarantineV152Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(152, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_config_parser_rejected_before_and_after_change(self):
        import configparser
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        parser = configparser.ConfigParser()
        self.assertIsNone(freeze_factory_metadata_tree({"parser": parser}))
        parser["security"] = {"mode": "hold"}
        self.assertIsNone(freeze_factory_metadata_tree({"parser": parser}))
        parser["security"]["mode"] = "deny"
        self.assertIsNone(freeze_factory_metadata_tree({"parser": parser}))

    def test_raw_parser_and_subclass_rejected(self):
        import configparser
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowParser(configparser.RawConfigParser):
            pass
        for parser in (configparser.RawConfigParser(), ShadowParser()):
            with self.subTest(kind=type(parser).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [{"parser": parser}]}))

    def test_section_proxy_rejected_without_getting_values(self):
        import configparser
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        parser = configparser.ConfigParser()
        parser["security"] = {"mode": "deny"}
        section = parser["security"]
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"section": section}]}))
        self.assertEqual(section["mode"], "deny")

    def test_argparse_namespace_rejected_before_and_after_mutation(self):
        import argparse
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        namespace = argparse.Namespace(mode="hold")
        self.assertIsNone(freeze_factory_metadata_tree({"args": namespace}))
        namespace.mode = "deny"
        self.assertIsNone(freeze_factory_metadata_tree({"args": namespace}))

    def test_parser_subclass_rejected_without_parse_hooks(self):
        import argparse
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileParser(argparse.ArgumentParser):
            def parse_args(self, *args, **kwargs):
                raise AssertionError("parse_args executed")
            def parse_known_args(self, *args, **kwargs):
                raise AssertionError("parse_known_args executed")
            def __repr__(self):
                raise AssertionError("repr executed")
        parser = HostileParser(add_help=False)
        self.assertIsNone(freeze_factory_metadata_tree({"parser": parser}))

    def test_factory_probe_injecting_namespace_fails_closed(self):
        import argparse
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = argparse.Namespace(mode="deny")
        def tampered_factory(self):
            result = original(self)
            fn.pp_v152_namespace = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v152_namespace"):
                del fn.pp_v152_namespace


class HTTPClientSessionQuarantineV153Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(153, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_http_connection_rejected_without_connecting(self):
        import http.client
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        connection = http.client.HTTPConnection("invalid.example", timeout=1)
        try:
            self.assertIsNone(freeze_factory_metadata_tree({"connection": connection}))
            self.assertIsNone(connection.sock)
            connection._HTTPConnection__state = "synthetic-changed"
            self.assertIsNone(freeze_factory_metadata_tree({"connection": connection}))
        finally:
            connection.close()

    def test_https_connection_rejected_without_network_access(self):
        import http.client
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        connection = http.client.HTTPSConnection("invalid.example", timeout=1)
        try:
            self.assertIsNone(freeze_factory_metadata_tree(
                {"nested": [{"connection": connection}]}))
            self.assertIsNone(connection.sock)
        finally:
            connection.close()

    def test_request_rejected_before_and_after_header_mutation(self):
        import urllib.request
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        request = urllib.request.Request("https://invalid.example/")
        self.assertIsNone(freeze_factory_metadata_tree({"request": request}))
        request.add_header("X-Test", "changed")
        self.assertIsNone(freeze_factory_metadata_tree({"request": request}))

    def test_cookie_jar_and_file_backed_subclasses_rejected(self):
        import http.cookiejar
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        for jar in (http.cookiejar.CookieJar(),
                    http.cookiejar.MozillaCookieJar(),
                    http.cookiejar.LWPCookieJar()):
            with self.subTest(kind=type(jar).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [{"cookies": jar}]}))

    def test_hostile_request_subclass_rejected_without_hooks(self):
        import urllib.request
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileRequest(urllib.request.Request):
            def get_header(self, *args, **kwargs):
                raise AssertionError("header hook executed")
            def __repr__(self):
                raise AssertionError("repr hook executed")
        request = HostileRequest("https://invalid.example/")
        self.assertIsNone(freeze_factory_metadata_tree({"request": request}))

    def test_factory_probe_injecting_cookie_jar_fails_closed(self):
        import http.cookiejar
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = http.cookiejar.CookieJar()
        def tampered_factory(self):
            result = original(self)
            fn.pp_v153_cookiejar = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v153_cookiejar"):
                del fn.pp_v153_cookiejar


class ContextManagerStateQuarantineV154Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(154, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_exit_stack_rejected_before_and_after_callback_registration(self):
        import contextlib
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        callbacks = []
        stack = contextlib.ExitStack()
        try:
            self.assertIsNone(freeze_factory_metadata_tree({"stack": stack}))
            stack.callback(lambda: callbacks.append("closed"))
            self.assertIsNone(freeze_factory_metadata_tree(
                {"nested": [{"stack": stack}]}))
            self.assertEqual(callbacks, [])
        finally:
            stack.close()
        self.assertEqual(callbacks, ["closed"])

    def test_async_exit_stack_rejected_without_running_callbacks(self):
        import contextlib
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        stack = contextlib.AsyncExitStack()
        self.assertIsNone(freeze_factory_metadata_tree({"stack": stack}))
        self.assertEqual(len(stack._exit_callbacks), 0)

    def test_stdout_redirector_rejected_without_entering(self):
        import contextlib
        import io
        import sys
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        target = io.StringIO()
        redirector = contextlib.redirect_stdout(target)
        current = sys.stdout
        self.assertIsNone(freeze_factory_metadata_tree({"redirect": redirector}))
        self.assertIs(sys.stdout, current)

    def test_stderr_redirector_and_subclasses_rejected(self):
        import contextlib
        import io
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class ShadowRedirect(contextlib.redirect_stderr):
            pass
        for manager in (contextlib.redirect_stderr(io.StringIO()),
                        ShadowRedirect(io.StringIO())):
            with self.subTest(kind=type(manager).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [{"manager": manager}]}))

    def test_hostile_stack_hooks_are_never_invoked(self):
        import contextlib
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileStack(contextlib.ExitStack):
            def __enter__(self):
                raise AssertionError("enter executed")
            def __exit__(self, *args):
                raise AssertionError("exit executed")
            def close(self):
                raise AssertionError("close executed")
            def __repr__(self):
                raise AssertionError("repr executed")
        manager = HostileStack()
        self.assertIsNone(freeze_factory_metadata_tree({"stack": manager}))

    def test_factory_probe_injecting_exit_stack_fails_closed(self):
        import contextlib
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = contextlib.ExitStack()
        def tampered_factory(self):
            result = original(self)
            fn.pp_v154_exit_stack = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v154_exit_stack"):
                del fn.pp_v154_exit_stack
            payload.close()


class XMLTreeStateQuarantineV155Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(155, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_element_rejected_before_and_after_attribute_change(self):
        import xml.etree.ElementTree as ET
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        element = ET.Element("security", {"decision": "hold"})
        self.assertIsNone(freeze_factory_metadata_tree({"element": element}))
        element.set("decision", "deny")
        self.assertIsNone(freeze_factory_metadata_tree({"element": element}))

    def test_nested_element_rejected_before_and_after_child_mutation(self):
        import xml.etree.ElementTree as ET
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        element = ET.Element("parent")
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"element": element}]}))
        ET.SubElement(element, "child").text = "changed"
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"element": element}]}))

    def test_element_tree_rejected_before_and_after_root_change(self):
        import xml.etree.ElementTree as ET
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        tree = ET.ElementTree(ET.Element("original"))
        self.assertIsNone(freeze_factory_metadata_tree({"tree": tree}))
        tree._setroot(ET.Element("replacement"))
        self.assertIsNone(freeze_factory_metadata_tree({"tree": tree}))

    def test_element_subclass_rejected_without_instance_hooks(self):
        import xml.etree.ElementTree as ET
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileElement(ET.Element):
            def __iter__(self):
                raise AssertionError("iteration hook executed")
            def __repr__(self):
                raise AssertionError("representation hook executed")
        element = HostileElement("safe")
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"element": element}]}))

    def test_element_tree_subclass_rejected_without_root_hooks(self):
        import xml.etree.ElementTree as ET
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileTree(ET.ElementTree):
            def getroot(self):
                raise AssertionError("root hook executed")
            def iter(self, *args, **kwargs):
                raise AssertionError("iter hook executed")
        tree = HostileTree(ET.Element("safe"))
        self.assertIsNone(freeze_factory_metadata_tree({"tree": tree}))

    def test_factory_probe_injecting_xml_element_fails_closed(self):
        import xml.etree.ElementTree as ET
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = ET.Element("synthetic")
        def tampered_factory(self):
            result = original(self)
            fn.pp_v155_xml_element = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v155_xml_element"):
                del fn.pp_v155_xml_element


class DecimalContextStateQuarantineV156Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(156, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_decimal_context_rejected_before_and_after_precision_change(self):
        import decimal
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        context = decimal.Context(prec=28)
        self.assertIsNone(freeze_factory_metadata_tree({"context": context}))
        context.prec = 12
        self.assertIsNone(freeze_factory_metadata_tree({"context": context}))

    def test_decimal_context_rejected_before_and_after_rounding_change(self):
        import decimal
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        context = decimal.Context(prec=28)
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"context": context}]}))
        context.rounding = decimal.ROUND_DOWN
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"context": context}]}))

    def test_decimal_context_traps_mutation_does_not_escape(self):
        import decimal
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        context = decimal.Context()
        self.assertIsNone(freeze_factory_metadata_tree({"context": context}))
        context.traps[decimal.Inexact] = True
        self.assertIsNone(freeze_factory_metadata_tree({"context": context}))

    def test_decimal_context_signal_flags_mutation_does_not_escape(self):
        import decimal
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        context = decimal.Context()
        self.assertIsNone(freeze_factory_metadata_tree({"context": context}))
        context.flags[decimal.Inexact] = True
        self.assertIsNone(freeze_factory_metadata_tree({"context": context}))

    def test_decimal_context_subclass_rejected_without_instance_hooks(self):
        import decimal
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileContext(decimal.Context):
            def __repr__(self):
                raise AssertionError("representation hook executed")
            def create_decimal(self, *args, **kwargs):
                raise AssertionError("arithmetic hook executed")
        context = HostileContext(prec=28)
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"context": context}]}))

    def test_factory_probe_injecting_decimal_context_fails_closed(self):
        import decimal
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = decimal.Context(prec=28)
        def tampered_factory(self):
            result = original(self)
            fn.pp_v156_decimal_context = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v156_decimal_context"):
                del fn.pp_v156_decimal_context


class SerializationRuntimeStateQuarantineV157Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(157, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_pickle_writer_rejected_before_and_after_dump(self):
        import io
        import pickle
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        buffer = io.BytesIO()
        pickler = pickle.Pickler(buffer)
        self.assertIsNone(freeze_factory_metadata_tree({"writer": pickler}))
        pickler.dump({"synthetic": 157})
        self.assertGreater(len(buffer.getvalue()), 0)
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"writer": pickler}]}))

    def test_pickle_reader_rejected_before_and_after_load(self):
        import io
        import pickle
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        data = pickle.dumps(("synthetic", 157))
        unpickler = pickle.Unpickler(io.BytesIO(data))
        self.assertIsNone(freeze_factory_metadata_tree({"reader": unpickler}))
        self.assertEqual(unpickler.load(), ("synthetic", 157))
        self.assertIsNone(freeze_factory_metadata_tree({"reader": unpickler}))

    def test_json_encoder_rejected_before_and_after_setting_change(self):
        import json
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        encoder = json.JSONEncoder(sort_keys=False)
        self.assertIsNone(freeze_factory_metadata_tree({"encoder": encoder}))
        encoder.sort_keys = True
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"encoder": encoder}]}))

    def test_json_decoder_rejected_before_and_after_setting_change(self):
        import json
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        decoder = json.JSONDecoder()
        self.assertIsNone(freeze_factory_metadata_tree({"decoder": decoder}))
        decoder.synthetic_state = {"count": 157}
        self.assertIsNone(freeze_factory_metadata_tree({"decoder": decoder}))

    def test_hostile_json_subclasses_rejected_without_serializing(self):
        import json
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileEncoder(json.JSONEncoder):
            def encode(self, *args, **kwargs):
                raise AssertionError("encode hook executed")
            def __repr__(self):
                raise AssertionError("repr hook executed")
        class HostileDecoder(json.JSONDecoder):
            def decode(self, *args, **kwargs):
                raise AssertionError("decode hook executed")
            def __repr__(self):
                raise AssertionError("repr hook executed")
        self.assertIsNone(freeze_factory_metadata_tree(
            {"encoder": HostileEncoder()}))
        self.assertIsNone(freeze_factory_metadata_tree(
            {"decoder": HostileDecoder()}))

    def test_factory_probe_injecting_pickler_fails_closed(self):
        import io
        import pickle
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = pickle.Pickler(io.BytesIO())
        def tampered_factory(self):
            result = original(self)
            fn.pp_v157_pickler = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v157_pickler"):
                del fn.pp_v157_pickler


class HashHMACStateQuarantineV158Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(158, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_sha256_rejected_before_and_after_update(self):
        import hashlib
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        payload = hashlib.sha256()
        self.assertIsNone(freeze_factory_metadata_tree({"digest": payload}))
        before = payload.copy().digest()
        payload.update(b"synthetic-change")
        self.assertNotEqual(before, payload.copy().digest())
        self.assertIsNone(freeze_factory_metadata_tree({"digest": payload}))

    def test_sha3_and_shake_rejected_without_state_change(self):
        import hashlib
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        for payload in (hashlib.sha3_256(), hashlib.shake_128()):
            with self.subTest(algorithm=payload.name):
                before = payload.copy().digest(
                    16) if payload.name.startswith("shake") else payload.copy().digest()
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [{"digest": payload}]}))
                after = payload.copy().digest(
                    16) if payload.name.startswith("shake") else payload.copy().digest()
                self.assertEqual(before, after)

    def test_blake2_sha512_and_md5_types_rejected(self):
        import hashlib
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        for payload in (hashlib.blake2b(), hashlib.blake2s(),
                        hashlib.sha512(), hashlib.md5(), hashlib.sha1()):
            with self.subTest(algorithm=payload.name):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"digest": payload}))

    def test_hmac_rejected_before_and_after_update(self):
        import hashlib
        import hmac
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        payload = hmac.new(b"local-test-key", digestmod=hashlib.sha256)
        self.assertIsNone(freeze_factory_metadata_tree({"mac": payload}))
        before = payload.copy().digest()
        payload.update(b"synthetic-change")
        self.assertNotEqual(before, payload.copy().digest())
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"mac": payload}]}))

    def test_hmac_subclass_rejected_without_hooks(self):
        import hashlib
        import hmac
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileHMAC(hmac.HMAC):
            def update(self, *args, **kwargs):
                raise AssertionError("update hook executed")
            def digest(self):
                raise AssertionError("digest hook executed")
            def __repr__(self):
                raise AssertionError("representation hook executed")
        payload = HostileHMAC(b"local-test-key", digestmod=hashlib.sha256)
        self.assertIsNone(freeze_factory_metadata_tree({"mac": payload}))

    def test_factory_probe_injecting_digest_fails_closed(self):
        import hashlib
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = hashlib.sha256()
        def tampered_factory(self):
            result = original(self)
            fn.pp_v158_digest = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v158_digest"):
                del fn.pp_v158_digest


class CompressionStreamStateQuarantineV159Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(159, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_zlib_compressor_rejected_before_and_after_update(self):
        import zlib
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        stream = zlib.compressobj()
        self.assertIsNone(freeze_factory_metadata_tree({"compressor": stream}))
        stream.compress(b"synthetic-compressed-payload" * 4)
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"compressor": stream}]}))

    def test_zlib_decompressor_rejected_before_and_after_update(self):
        import zlib
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        stream = zlib.decompressobj()
        self.assertIsNone(freeze_factory_metadata_tree({"decompressor": stream}))
        self.assertEqual(stream.decompress(zlib.compress(b"safe")), b"safe")
        self.assertIsNone(freeze_factory_metadata_tree({"decompressor": stream}))

    def test_bz2_compressor_and_decompressor_rejected(self):
        import bz2
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        compressor = bz2.BZ2Compressor()
        decompressor = bz2.BZ2Decompressor()
        self.assertIsNone(freeze_factory_metadata_tree({"compressor": compressor}))
        self.assertIsNone(freeze_factory_metadata_tree({"decompressor": decompressor}))
        compressor.compress(b"local-only-payload")
        self.assertEqual(decompressor.decompress(bz2.compress(b"safe")), b"safe")
        self.assertIsNone(freeze_factory_metadata_tree({"compressor": compressor}))
        self.assertIsNone(freeze_factory_metadata_tree({"decompressor": decompressor}))

    def test_lzma_compressor_and_decompressor_rejected(self):
        import lzma
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        compressor = lzma.LZMACompressor()
        decompressor = lzma.LZMADecompressor()
        self.assertIsNone(freeze_factory_metadata_tree({"compressor": compressor}))
        self.assertIsNone(freeze_factory_metadata_tree({"decompressor": decompressor}))
        compressor.compress(b"local-only-payload")
        self.assertEqual(decompressor.decompress(lzma.compress(b"safe")), b"safe")
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"compressor": compressor}]}))
        self.assertIsNone(freeze_factory_metadata_tree({"decompressor": decompressor}))

    def test_snapshot_rejection_does_not_consume_compressed_input(self):
        import zlib
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        stream = zlib.decompressobj()
        self.assertIsNone(freeze_factory_metadata_tree({"stream": stream}))
        self.assertEqual(stream.decompress(zlib.compress(b"after")), b"after")
        self.assertEqual(stream.unconsumed_tail, b"")

    def test_factory_probe_injecting_compressor_fails_closed(self):
        import zlib
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = zlib.compressobj()
        def tampered_factory(self):
            result = original(self)
            fn.pp_v159_compressor = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v159_compressor"):
                del fn.pp_v159_compressor


class CSVStreamStateQuarantineV160Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(160, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_csv_reader_rejected_before_and_after_advancing(self):
        import csv
        import io
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        reader = csv.reader(io.StringIO("first,1\nsecond,2\n"))
        self.assertIsNone(freeze_factory_metadata_tree({"reader": reader}))
        self.assertEqual(next(reader), ["first", "1"])
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"reader": reader}]}))
        self.assertEqual(next(reader), ["second", "2"])

    def test_csv_writer_rejected_before_and_after_writing(self):
        import csv
        import io
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        target = io.StringIO()
        writer = csv.writer(target)
        self.assertIsNone(freeze_factory_metadata_tree({"writer": writer}))
        writer.writerow(["synthetic", "160"])
        self.assertIsNone(freeze_factory_metadata_tree({"writer": writer}))
        self.assertIn("synthetic", target.getvalue())

    def test_dict_reader_rejected_without_consuming_header(self):
        import csv
        import io
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        source = io.StringIO("name,value\nsynthetic,160\n")
        reader = csv.DictReader(source)
        before = source.tell()
        self.assertIsNone(freeze_factory_metadata_tree({"reader": reader}))
        self.assertEqual(source.tell(), before)
        self.assertEqual(next(reader), {"name": "synthetic", "value": "160"})
        self.assertIsNone(freeze_factory_metadata_tree({"reader": reader}))

    def test_dict_writer_rejected_before_and_after_field_change(self):
        import csv
        import io
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        target = io.StringIO()
        writer = csv.DictWriter(target, fieldnames=["name"])
        self.assertIsNone(freeze_factory_metadata_tree({"writer": writer}))
        writer.fieldnames.append("value")
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"writer": writer}]}))
        writer.writerow({"name": "synthetic", "value": "160"})

    def test_hostile_dict_reader_subclass_rejected_without_hooks(self):
        import csv
        import io
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileReader(csv.DictReader):
            def __next__(self):
                raise AssertionError("iteration hook executed")
            def __repr__(self):
                raise AssertionError("representation hook executed")
        reader = HostileReader(io.StringIO("name\nvalue\n"))
        self.assertIsNone(freeze_factory_metadata_tree({"reader": reader}))

    def test_factory_probe_injecting_csv_reader_fails_closed(self):
        import csv
        import io
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = csv.reader(io.StringIO("name\nvalue\n"))
        def tampered_factory(self):
            result = original(self)
            fn.pp_v160_csv_reader = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v160_csv_reader"):
                del fn.pp_v160_csv_reader


class DOMNodeStateQuarantineV161Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(161, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_document_rejected_before_and_after_root_change(self):
        from xml.dom import minidom
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        document = minidom.Document()
        self.assertIsNone(freeze_factory_metadata_tree({"document": document}))
        root = document.createElement("root")
        document.appendChild(root)
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"document": document}]}))

    def test_element_rejected_before_and_after_attribute_change(self):
        from xml.dom import minidom
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        document = minidom.Document()
        element = document.createElement("gate")
        self.assertIsNone(freeze_factory_metadata_tree({"element": element}))
        element.setAttribute("authorization", "DENY")
        self.assertIsNone(freeze_factory_metadata_tree({"element": element}))

    def test_text_rejected_before_and_after_data_change(self):
        from xml.dom import minidom
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        document = minidom.Document()
        node = document.createTextNode("hold")
        self.assertIsNone(freeze_factory_metadata_tree({"text": node}))
        node.data = "deny"
        self.assertIsNone(freeze_factory_metadata_tree({"text": node}))

    def test_attribute_and_comment_nodes_rejected(self):
        from xml.dom import minidom
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        document = minidom.Document()
        for node in (document.createAttribute("status"),
                     document.createComment("local-only")):
            with self.subTest(kind=type(node).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [{"node": node}]}))

    def test_hostile_node_subclass_rejected_without_hooks(self):
        from xml.dom import minidom
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileElement(minidom.Element):
            def toxml(self, *args, **kwargs):
                raise AssertionError("serialization hook executed")
            def __repr__(self):
                raise AssertionError("representation hook executed")
        node = HostileElement("synthetic")
        self.assertIsNone(freeze_factory_metadata_tree({"node": node}))

    def test_factory_probe_injecting_dom_document_fails_closed(self):
        from xml.dom import minidom
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = minidom.Document()
        def tampered_factory(self):
            result = original(self)
            fn.pp_v161_document = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v161_document"):
                del fn.pp_v161_document


class IncrementalParserStateQuarantineV162Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(162, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_html_parser_rejected_before_and_after_feed(self):
        from html.parser import HTMLParser
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        parser = HTMLParser()
        self.assertIsNone(freeze_factory_metadata_tree({"parser": parser}))
        parser.feed("<b>local</b>")
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"parser": parser}]}))
        parser.close()

    def test_html_parser_pending_input_is_not_consumed(self):
        from html.parser import HTMLParser
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        parser = HTMLParser()
        parser.feed("<p")
        before = parser.rawdata
        self.assertIsNone(freeze_factory_metadata_tree({"parser": parser}))
        self.assertEqual(parser.rawdata, before)
        parser.feed(">safe</p>")
        parser.close()

    def test_xml_pull_parser_rejected_before_and_after_feed(self):
        import xml.etree.ElementTree as ET
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        parser = ET.XMLPullParser(events=("start", "end"))
        self.assertIsNone(freeze_factory_metadata_tree({"parser": parser}))
        parser.feed("<root><child/></root>")
        self.assertIsNone(freeze_factory_metadata_tree({"parser": parser}))
        events = list(parser.read_events())
        self.assertTrue(events)

    def test_xml_pull_parser_pending_events_unconsumed(self):
        import xml.etree.ElementTree as ET
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        parser = ET.XMLPullParser(events=("end",))
        parser.feed("<root/>")
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"parser": parser}]}))
        self.assertEqual([element.tag for _, element in parser.read_events()], ["root"])

    def test_hostile_html_subclass_rejected_without_hooks(self):
        from html.parser import HTMLParser
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileParser(HTMLParser):
            def feed(self, *args, **kwargs):
                raise AssertionError("feed hook executed")
            def close(self):
                raise AssertionError("close hook executed")
            def __repr__(self):
                raise AssertionError("repr hook executed")
        parser = HostileParser()
        self.assertIsNone(freeze_factory_metadata_tree({"parser": parser}))

    def test_factory_probe_injecting_xml_pull_parser_fails_closed(self):
        import xml.etree.ElementTree as ET
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = ET.XMLPullParser()
        def tampered_factory(self):
            result = original(self)
            fn.pp_v162_pull_parser = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v162_pull_parser"):
                del fn.pp_v162_pull_parser


class EmailFeedParserStateQuarantineV163Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(163, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_text_feed_parser_rejected_before_and_after_feed(self):
        from email.feedparser import FeedParser
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        parser = FeedParser()
        self.assertIsNone(freeze_factory_metadata_tree({"parser": parser}))
        parser.feed("Subject: Synthetic\n\nlocal")
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"parser": parser}]}))
        self.assertEqual(parser.close()["Subject"], "Synthetic")

    def test_bytes_feed_parser_rejected_before_and_after_feed(self):
        from email.feedparser import BytesFeedParser
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        parser = BytesFeedParser()
        self.assertIsNone(freeze_factory_metadata_tree({"parser": parser}))
        parser.feed(b"Subject: Binary\n\nlocal")
        self.assertIsNone(freeze_factory_metadata_tree({"parser": parser}))
        self.assertEqual(parser.close()["Subject"], "Binary")

    def test_incomplete_headers_rejected_without_processing_buffer(self):
        from email.feedparser import FeedParser
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        parser = FeedParser()
        parser.feed("Subject: Part")
        self.assertIsNone(freeze_factory_metadata_tree({"parser": parser}))
        parser.feed("ial\n\nbody")
        self.assertEqual(parser.close()["Subject"], "Partial")

    def test_multiple_feed_chunks_rejected_in_nested_metadata(self):
        from email.feedparser import BytesFeedParser
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        parser = BytesFeedParser()
        parser.feed(b"From: local@example.invalid\n")
        self.assertIsNone(freeze_factory_metadata_tree(
            {"layer": [{"parser": parser}]}))
        parser.feed(b"Subject: Test\n\nbody")
        self.assertIsNone(freeze_factory_metadata_tree(
            {"layer": [{"parser": parser}]}))
        self.assertEqual(parser.close()["Subject"], "Test")

    def test_hostile_feed_parser_subclass_rejected_without_hooks(self):
        from email.feedparser import FeedParser
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileParser(FeedParser):
            def feed(self, *args, **kwargs):
                raise AssertionError("feed hook executed")
            def close(self):
                raise AssertionError("close hook executed")
            def __repr__(self):
                raise AssertionError("repr hook executed")
        parser = HostileParser()
        self.assertIsNone(freeze_factory_metadata_tree({"parser": parser}))

    def test_factory_probe_injecting_mail_parser_fails_closed(self):
        from email.feedparser import BytesFeedParser
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = BytesFeedParser()
        def tampered_factory(self):
            result = original(self)
            fn.pp_v163_feed_parser = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v163_feed_parser"):
                del fn.pp_v163_feed_parser


class LiveMappingViewQuarantineV164Tests(unittest.TestCase):
    def make_runner(self):
        return unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)

    def test_exact_supported_metadata_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
        )
        metadata = {"checks": [(164, "safe"), {"accepted": True}]}
        snapshot = freeze_factory_metadata_tree(metadata)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(metadata, snapshot))

    def test_keys_view_rejected_before_and_after_mapping_mutation(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        mapping = {"first": 1}
        view = mapping.keys()
        self.assertIsNone(freeze_factory_metadata_tree({"keys": view}))
        mapping["second"] = 2
        self.assertIsNone(freeze_factory_metadata_tree({"keys": view}))
        self.assertEqual(list(view), ["first", "second"])

    def test_values_view_rejected_before_and_after_inplace_change(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        mapping = {"key": "original"}
        view = mapping.values()
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"values": view}]}))
        mapping["key"] = "changed"
        self.assertIsNone(freeze_factory_metadata_tree(
            {"nested": [{"values": view}]}))
        self.assertEqual(list(view), ["changed"])

    def test_items_view_rejected_before_and_after_reinsertion(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        mapping = {"a": 1, "b": 2}
        view = mapping.items()
        self.assertIsNone(freeze_factory_metadata_tree({"items": view}))
        mapping["a"] = 3
        self.assertIsNone(freeze_factory_metadata_tree({"items": view}))
        self.assertEqual(list(view), [("a", 3), ("b", 2)])

    def test_mapping_view_abstract_family_and_nested_rejection(self):
        import collections.abc
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        mapping = {"name": "synthetic"}
        for view in (collections.abc.KeysView(mapping),
                     collections.abc.ValuesView(mapping),
                     collections.abc.ItemsView(mapping)):
            with self.subTest(view_type=type(view).__name__):
                self.assertIsNone(freeze_factory_metadata_tree(
                    {"nested": [{"view": view}]}))

    def test_hostile_mapping_view_subclass_rejected_without_hooks(self):
        import collections.abc
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        class HostileKeysView(collections.abc.KeysView):
            def __iter__(self):
                raise AssertionError("iteration hook executed")
            def __len__(self):
                raise AssertionError("length hook executed")
            def __repr__(self):
                raise AssertionError("representation hook executed")
        view = HostileKeysView({"name": "synthetic"})
        self.assertIsNone(freeze_factory_metadata_tree({"keys": view}))

    def test_factory_probe_injecting_live_dict_view_fails_closed(self):
        runner = self.make_runner()
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        mapping = {"key": "original"}
        payload = mapping.keys()
        def tampered_factory(self):
            result = original(self)
            fn.pp_v164_dict_keys = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v164_dict_keys"):
                del fn.pp_v164_dict_keys



class StatefulInstanceQuarantineV165Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        self.freeze = freeze_factory_metadata_tree

    def test_exact_supported_metadata_retained(self):
        from pp_recovery_strict_ci_runner import verify_factory_metadata_tree
        metadata = {"checks": [(165, "safe"), {"accepted": True}]}
        snap = self.freeze(metadata)
        self.assertIsNotNone(snap)
        self.assertTrue(verify_factory_metadata_tree(metadata, snap))

    def test_instance_dictionary_rejected_before_and_after_change(self):
        class State:
            pass
        value = State()
        value.count = 1
        self.assertIsNone(self.freeze({"state": value}))
        value.count = 2
        self.assertIsNone(self.freeze({"state": value}))

    def test_slot_only_instance_rejected_before_and_after_change(self):
        class State:
            __slots__ = ("count",)
        value = State()
        value.count = 1
        self.assertIsNone(self.freeze({"state": value}))
        value.count = 2
        self.assertIsNone(self.freeze({"state": value}))

    def test_inherited_slot_state_rejected_nested(self):
        class Parent:
            __slots__ = ("count",)
        class Child(Parent):
            __slots__ = ()
        value = Child()
        value.count = 1
        self.assertIsNone(self.freeze({"nested": [{"value": value}]}))

    def test_hostile_instance_hooks_not_called(self):
        class Hostile:
            __slots__ = ()
            def __getattribute__(self, name):
                raise AssertionError("instance attribute hook invoked")
            def __repr__(self):
                raise AssertionError("repr invoked")
            def __eq__(self, other):
                raise AssertionError("comparison invoked")
        self.assertIsNone(self.freeze({"hostile": Hostile()}))

    def test_plain_identity_safe_object_retained(self):
        from pp_recovery_strict_ci_runner import verify_factory_metadata_tree
        item = object()
        snapshot = self.freeze({"opaque": item})
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree({"opaque": item}, snapshot))

    def test_factory_probe_injecting_mutable_instance_fails_closed(self):
        class State:
            pass
        payload = State()
        payload.count = 1
        runner = unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        def tampered_factory(self):
            result = original(self)
            fn.pp_v165_instance = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v165_instance"):
                del fn.pp_v165_instance



class OpaqueMetadataAllowlistV166Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import freeze_factory_metadata_tree
        self.freeze = freeze_factory_metadata_tree

    def test_exact_featureless_object_accepted(self):
        from pp_recovery_strict_ci_runner import verify_factory_metadata_tree
        obj = object()
        snapshot = self.freeze({"object": obj})
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree({"object": obj}, snapshot))

    def test_explicit_scalar_and_nested_container_still_accepted(self):
        from pp_recovery_strict_ci_runner import verify_factory_metadata_tree
        value = {"nested": [None, True, 166, ("immutable", b"yes")]}
        snapshot = self.freeze(value)
        self.assertIsNotNone(snapshot)
        self.assertTrue(verify_factory_metadata_tree(value, snapshot))

    def test_exact_native_opaque_type_rejected(self):
        import decimal
        self.assertIsNone(self.freeze({"unknown": decimal.Decimal("3.5")}))

    def test_nested_native_opaque_type_rejected(self):
        import fractions
        self.assertIsNone(self.freeze({"deep": [{"native": fractions.Fraction(1, 3)}]}))

    def test_known_mutable_dictionary_and_slots_still_rejected(self):
        class State:
            __slots__ = ("value",)
        self.assertIsNone(self.freeze({"state": State()}))
        self.assertIsNone(self.freeze({"state": {"deep": [State()]}}))

    def test_exact_executable_metadata_preserves_existing_path(self):
        def fn():
            return 166
        snapshot = self.freeze({"function": fn})
        self.assertIsNotNone(snapshot)

    def test_factory_probe_injecting_unapproved_native_type_fails_closed(self):
        import decimal
        runner = unittest.TextTestRunner(
            stream=StringIO(), verbosity=2, resultclass=TrackingTextTestResult)
        fn = type(runner.stream).writeln
        original = unittest.TextTestRunner._makeResult
        payload = decimal.Decimal("166")
        def tampered_factory(self):
            result = original(self)
            fn.pp_v166_opaque = payload
            return result
        try:
            with patch.object(unittest.TextTestRunner, "_makeResult", tampered_factory):
                self.assertFalse(verify_runner_result_factory_output(
                    runner, snapshot_tracking_result_callbacks()))
        finally:
            if hasattr(fn, "pp_v166_opaque"):
                del fn.pp_v166_opaque



class FunctionCodeBindingV167Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree

    def test_function_code_snapshot_accepted(self):
        def target():
            return 167
        snap = self.freeze({"function": target})
        self.assertIsNotNone(snap)
        self.assertTrue(self.verify({"function": target}, snap))

    def test_inplace_code_swap_rejected(self):
        def target():
            return 1
        def replacement():
            return 2
        snap = self.freeze({"fn": target})
        target.__code__ = replacement.__code__
        self.assertFalse(self.verify({"fn": target}, snap))

    def test_code_swap_and_restore_accepted(self):
        def target():
            return 1
        def replacement():
            return 2
        original = target.__code__
        snap = self.freeze({"fn": target})
        target.__code__ = replacement.__code__
        self.assertFalse(self.verify({"fn": target}, snap))
        target.__code__ = original
        self.assertTrue(self.verify({"fn": target}, snap))

    def test_function_substitution_rejected(self):
        def target():
            return 1
        def other():
            return 1
        snap = self.freeze({"fn": target})
        self.assertFalse(self.verify({"fn": other}, snap))

    def test_nested_function_code_swap_rejected(self):
        def target():
            return 1
        def replacement():
            return 2
        payload = {"nested": [{"callbacks": (target,)}]}
        snap = self.freeze(payload)
        target.__code__ = replacement.__code__
        self.assertFalse(self.verify(payload, snap))

    def test_malformed_function_code_snapshot_rejected(self):
        def target():
            return 1
        snap = self.freeze(target)
        self.assertIsNotNone(snap)
        self.assertFalse(self.verify(target, ("function_code", type(target), (target, object()))))
        self.assertFalse(self.verify(target, ("function_code", type(target), (target,))))
        self.assertTrue(self.verify(target, snap))

    def test_other_metadata_compatibility(self):
        payload = {"safe": [167, True, None, ("unchanged", b"bytes")]}
        snap = self.freeze(payload)
        self.assertIsNotNone(snap)
        self.assertTrue(self.verify(payload, snap))


class FunctionDefaultsContinuityV168Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree

    def test_unchanged_function_defaults_accepted(self):
        def target(value=168, *, mode="safe"):
            return value
        snap = self.freeze({"function": target})
        self.assertIsNotNone(snap)
        self.assertTrue(self.verify({"function": target}, snap))

    def test_reassigned_positional_defaults_rejected(self):
        def target(value=1):
            return value
        snap = self.freeze({"fn": target})
        target.__defaults__ = (2,)
        self.assertFalse(self.verify({"fn": target}, snap))

    def test_reassigned_keyword_defaults_rejected(self):
        def target(*, mode="original"):
            return mode
        snap = self.freeze({"fn": target})
        target.__kwdefaults__ = {"mode": "changed"}
        self.assertFalse(self.verify({"fn": target}, snap))

    def test_inplace_mutation_of_list_default_rejected(self):
        def target(values=None):
            return values
        target.__defaults__ = ([1],)
        snap = self.freeze({"fn": target})
        target.__defaults__[0].append(2)
        self.assertFalse(self.verify({"fn": target}, snap))

    def test_inplace_mutation_of_keyword_default_rejected(self):
        def target(*, options=None):
            return options
        target.__kwdefaults__ = {"options": {"mode": "original"}}
        snap = self.freeze({"fn": target})
        target.__kwdefaults__["options"]["mode"] = "changed"
        self.assertFalse(self.verify({"fn": target}, snap))

    def test_nested_function_defaults_mutation_rejected(self):
        def target(value=1):
            return value
        payload = {"nested": [{"callbacks": (target,)}]}
        snap = self.freeze(payload)
        target.__defaults__ = (3,)
        self.assertFalse(self.verify(payload, snap))

    def test_unsafe_opaque_default_fails_closed(self):
        import decimal
        def target(value=None):
            return value
        target.__defaults__ = (decimal.Decimal("1.1"),)
        self.assertIsNone(self.freeze({"fn": target}))

    def test_code_swap_still_rejected(self):
        def target(value=1):
            return value
        def replacement(value=1):
            return 7
        snap = self.freeze({"fn": target})
        target.__code__ = replacement.__code__
        self.assertFalse(self.verify({"fn": target}, snap))



class FunctionAnnotationIntegrityV169Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree

    def test_unchanged_function_annotations_accepted(self):
        def target(value: int = 169) -> str:
            return str(value)
        snap = self.freeze({"function": target})
        self.assertIsNotNone(snap)
        self.assertTrue(self.verify({"function": target}, snap))

    def test_reassigned_annotation_dictionary_rejected(self):
        def target(value: int):
            return value
        snap = self.freeze({"fn": target})
        target.__annotations__ = {"value": str}
        self.assertFalse(self.verify({"fn": target}, snap))

    def test_inplace_annotation_change_rejected(self):
        def target(value: int):
            return value
        snap = self.freeze({"fn": target})
        target.__annotations__["value"] = str
        self.assertFalse(self.verify({"fn": target}, snap))

    def test_nested_mutable_annotation_change_rejected(self):
        def target(value):
            return value
        target.__annotations__ = {"value": {"options": ["original"]}}
        snap = self.freeze({"fn": target})
        target.__annotations__["value"]["options"].append("changed")
        self.assertFalse(self.verify({"fn": target}, snap))

    def test_nested_function_annotation_change_rejected(self):
        def target(value: int):
            return value
        payload = {"callbacks": [{"handler": target}]}
        snap = self.freeze(payload)
        target.__annotations__["value"] = str
        self.assertFalse(self.verify(payload, snap))

    def test_opaque_annotation_fails_closed(self):
        import decimal
        def target(value):
            return value
        target.__annotations__ = {"value": decimal.Decimal("3.14")}
        self.assertIsNone(self.freeze({"fn": target}))

    def test_annotation_callable_is_not_evaluated(self):
        class Hostile:
            def __call__(self):
                raise AssertionError("annotation invoked")
        def target(value):
            return value
        target.__annotations__ = {"value": Hostile()}
        self.assertIsNone(self.freeze({"fn": target}))

    def test_code_and_defaults_guards_remain_effective(self):
        def target(value: int = 1):
            return value
        def replacement(value: int = 1):
            return value + 1
        snap = self.freeze({"fn": target})
        target.__defaults__ = (2,)
        self.assertFalse(self.verify({"fn": target}, snap))
        target.__defaults__ = (1,)
        target.__code__ = replacement.__code__
        self.assertFalse(self.verify({"fn": target}, snap))



class FunctionAttributeDictionaryIntegrityV170Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree

    def test_unchanged_function_attribute_dictionary_accepted(self):
        def target():
            return 170
        target.description = "safe"
        snap = self.freeze({"function": target})
        self.assertIsNotNone(snap)
        self.assertTrue(self.verify({"function": target}, snap))

    def test_new_function_attribute_rejected(self):
        def target():
            return 170
        snap = self.freeze({"fn": target})
        target.extra = 1
        self.assertFalse(self.verify({"fn": target}, snap))

    def test_removed_function_attribute_rejected(self):
        def target():
            return 170
        target.version = 1
        snap = self.freeze({"fn": target})
        del target.version
        self.assertFalse(self.verify({"fn": target}, snap))

    def test_replaced_function_attribute_rejected(self):
        def target():
            return 170
        target.mode = "original"
        snap = self.freeze({"fn": target})
        target.mode = "replaced"
        self.assertFalse(self.verify({"fn": target}, snap))

    def test_nested_function_attribute_mutation_rejected(self):
        def target():
            return 170
        target.flags = {"enabled": [True]}
        payload = {"callbacks": [{"handler": target}]}
        snap = self.freeze(payload)
        target.flags["enabled"].append(False)
        self.assertFalse(self.verify(payload, snap))

    def test_unsupported_opaque_function_attribute_fails_closed(self):
        import decimal
        def target():
            return 170
        target.opaque = decimal.Decimal("1.7")
        self.assertIsNone(self.freeze({"fn": target}))

    def test_self_referential_function_attribute_fails_closed(self):
        def target():
            return 170
        target.self_reference = target
        self.assertIsNone(self.freeze({"fn": target}))

    def test_code_defaults_annotations_guards_remain_effective(self):
        def target(value: int = 1):
            return value
        def other(value: int = 1):
            return value + 1
        snapshot = self.freeze({"fn": target})
        target.__code__ = other.__code__
        self.assertFalse(self.verify({"fn": target}, snapshot))
        target.__code__ = other.__code__
        target.__defaults__ = (2,)
        self.assertFalse(self.verify({"fn": target}, snapshot))
        target.__defaults__ = (1,)
        target.__annotations__["value"] = str
        self.assertFalse(self.verify({"fn": target}, snapshot))



class NestedClosureCellIntegrityV171Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree

    def test_unchanged_closure_accepted(self):
        number = 171
        def target():
            return number
        snapshot = self.freeze({"function": target})
        self.assertIsNotNone(snapshot)
        self.assertTrue(self.verify({"function": target}, snapshot))

    def test_nonlocal_scalar_rebinding_rejected(self):
        number = 1
        def target():
            return number
        def mutate():
            nonlocal number
            number = 2
        snapshot = self.freeze({"function": target})
        mutate()
        self.assertFalse(self.verify({"function": target}, snapshot))

    def test_inplace_list_closure_mutation_rejected(self):
        entries = [1]
        def target():
            return entries
        snapshot = self.freeze({"fn": target})
        entries.append(2)
        self.assertFalse(self.verify({"fn": target}, snapshot))

    def test_nested_closure_dictionary_mutation_rejected(self):
        settings = {"mode": ["initial"]}
        def target():
            return settings
        payload = {"callbacks": [{"handler": target}]}
        snapshot = self.freeze(payload)
        settings["mode"].append("changed")
        self.assertFalse(self.verify(payload, snapshot))

    def test_unsupported_opaque_closure_rejected(self):
        import decimal
        value = decimal.Decimal("1.71")
        def target():
            return value
        self.assertIsNone(self.freeze({"function": target}))

    def test_closure_cell_identity_replacement_rejected(self):
        import types
        left = 1
        right = 1
        def original():
            return left
        def other():
            return right
        snapshot = self.freeze(original)
        self.assertIsNotNone(snapshot)
        substituted = (snapshot[0], types.FunctionType,
                       (*snapshot[2][:-1],
                        ((original.__code__.co_freevars[0], other.__closure__[0], snapshot[2][-1][0][2]),)))
        self.assertFalse(self.verify(original, substituted))
        self.assertTrue(self.verify(original, snapshot))

    def test_malformed_closure_proof_rejected(self):
        value = 2
        def target():
            return value
        snapshot = self.freeze(target)
        self.assertIsNotNone(snapshot)
        broken = (snapshot[0], snapshot[1],
                  (*snapshot[2][:-1], (("bad",),)))
        self.assertFalse(self.verify(target, broken))

    def test_existing_code_defaults_annotations_and_attributes_retained(self):
        value = 171
        def target(arg: int = 1):
            return value + arg
        target.label = "safe"
        snapshot = self.freeze(target)
        self.assertIsNotNone(snapshot)
        self.assertTrue(self.verify(target, snapshot))
        target.label = "unsafe"
        self.assertFalse(self.verify(target, snapshot))



class ClosureBindingCardinalityV172Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
            verify_function_closure_cells)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree
        self.verify_cells = verify_function_closure_cells

    def test_one_freevar_binding_accepted(self):
        label = "safe"
        def target():
            return label
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify(target, proof))

    def test_two_distinct_freevars_accepted(self):
        left, right = 1, 2
        def target():
            return left + right
        proof = self.freeze({"nested": target})
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify({"nested": target}, proof))

    def test_forged_binding_name_rejected(self):
        item = 172
        def target():
            return item
        proof = self.freeze(target)
        original = proof[2][-1][0]
        forged = ("not_item", original[1], original[2])
        modified = (proof[0], proof[1], (*proof[2][:-1], (forged,)))
        self.assertFalse(self.verify(target, modified))

    def test_reordered_freevar_names_rejected(self):
        first, second = 1, 2
        def target():
            return first + second
        proof = self.freeze(target)
        entries = proof[2][-1]
        forged = (proof[0], proof[1],
                  (*proof[2][:-1], tuple(reversed(entries))))
        self.assertFalse(self.verify(target, forged))

    def test_aliasing_two_cells_rejected(self):
        first, second = 1, 2
        def target():
            return first + second
        cells = target.__closure__
        entries = self.freeze(target)[2][-1]
        self.assertFalse(self.verify_cells(
            (cells[0], cells[0]), target.__code__.co_freevars,
            (entries[0], entries[0])))

    def test_cardinality_mismatch_rejected(self):
        item = 172
        def target():
            return item
        proof = self.freeze(target)
        self.assertFalse(self.verify_cells(
            target.__closure__, ("item", "other"), proof[2][-1]))

    def test_no_closure_still_accepted(self):
        def target(value=172):
            return value
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify(target, proof))

    def test_existing_mutation_guard_remains_effective(self):
        items = [172]
        def target():
            return items
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        items.append(173)
        self.assertFalse(self.verify(target, proof))


class FunctionIdentityMetadataV173Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree

    def test_unchanged_function_identity_labels_accepted(self):
        def target():
            """Stable function metadata."""
            return 173
        snapshot = self.freeze({"function": target})
        self.assertIsNotNone(snapshot)
        self.assertTrue(self.verify({"function": target}, snapshot))

    def test_function_name_reassignment_detected(self):
        def target():
            return 173
        snapshot = self.freeze(target)
        target.__name__ = "substituted"
        self.assertFalse(self.verify(target, snapshot))

    def test_function_qualname_reassignment_detected(self):
        def target():
            return 173
        snapshot = self.freeze(target)
        target.__qualname__ = "forged.Target"
        self.assertFalse(self.verify(target, snapshot))

    def test_function_module_reassignment_detected(self):
        def target():
            return 173
        snapshot = self.freeze(target)
        target.__module__ = "untrusted.module"
        self.assertFalse(self.verify(target, snapshot))

    def test_function_doc_reassignment_detected(self):
        def target():
            """Original documentation."""
            return 173
        snapshot = self.freeze(target)
        target.__doc__ = "Changed documentation."
        self.assertFalse(self.verify(target, snapshot))

    def test_nested_function_name_mutation_detected(self):
        def target():
            return 173
        payload = {"callbacks": [{"handler": target}]}
        snapshot = self.freeze(payload)
        target.__name__ = "renamed"
        self.assertFalse(self.verify(payload, snapshot))

    def test_unsupported_module_metadata_fails_closed(self):
        import decimal
        def target():
            return 173
        target.__module__ = decimal.Decimal("1.73")
        self.assertIsNone(self.freeze(target))

    def test_existing_closure_integrity_preserved(self):
        number = 173
        def target():
            return number
        snapshot = self.freeze(target)
        self.assertIsNotNone(snapshot)
        self.assertTrue(self.verify(target, snapshot))
        target.__closure__[0].cell_contents = 174
        self.assertFalse(self.verify(target, snapshot))


class FunctionMetadataContainerIdentityV174Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree

    def test_unchanged_function_metadata_container_identities(self):
        def target(value: int = 174, *, enabled=True):
            return value
        target.label = "safe"
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify(target, proof))

    def test_equal_content_positional_defaults_replacement_rejected(self):
        def target(value=174):
            return value
        proof = self.freeze(target)
        replacement = tuple([174])  # force a distinct tuple, not interned constant
        self.assertIsNot(replacement, target.__defaults__)
        target.__defaults__ = replacement
        self.assertFalse(self.verify(target, proof))

    def test_equal_content_keyword_defaults_replacement_rejected(self):
        def target(*, value=174):
            return value
        proof = self.freeze(target)
        target.__kwdefaults__ = {"value": 174}
        self.assertFalse(self.verify(target, proof))

    def test_equal_content_annotations_replacement_rejected(self):
        def target(value: int) -> int:
            return value
        proof = self.freeze(target)
        target.__annotations__ = dict(target.__annotations__)
        self.assertFalse(self.verify(target, proof))

    def test_equal_content_function_attribute_dictionary_replacement_rejected(self):
        def target():
            return 174
        target.label = "safe"
        proof = self.freeze(target)
        target.__dict__ = dict(vars(target))
        self.assertFalse(self.verify(target, proof))

    def test_nested_function_dictionary_replacement_rejected(self):
        def target():
            return 174
        target.flags = {"enabled": True}
        payload = {"nested": [{"fn": target}]}
        proof = self.freeze(payload)
        target.__dict__ = dict(vars(target))
        self.assertFalse(self.verify(payload, proof))

    def test_existing_inplace_mutation_detection_retained(self):
        def target(value=None):
            return value
        target.__defaults__ = ([174],)
        proof = self.freeze(target)
        target.__defaults__[0].append(175)
        self.assertFalse(self.verify(target, proof))

    def test_existing_closure_binding_detection_retained(self):
        value = 174
        def target():
            return value
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify(target, proof))
        target.__closure__[0].cell_contents = 175
        self.assertFalse(self.verify(target, proof))


class ClosureContentIdentityV175Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
            verify_function_closure_cells)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree
        self.verify_cells = verify_function_closure_cells

    def test_unchanged_captured_container_accepted(self):
        captured = [175]
        def target():
            return captured
        snapshot = self.freeze(target)
        self.assertIsNotNone(snapshot)
        self.assertTrue(self.verify(target, snapshot))

    def test_equal_content_list_rebinding_rejected(self):
        captured = [175]
        def target():
            return captured
        def rebind():
            nonlocal captured
            captured = list(captured)
        snapshot = self.freeze(target)
        rebind()
        self.assertFalse(self.verify(target, snapshot))

    def test_equal_content_dict_rebinding_rejected(self):
        captured = {"version": 175}
        def target():
            return captured
        def rebind():
            nonlocal captured
            captured = dict(captured)
        snapshot = self.freeze(target)
        rebind()
        self.assertFalse(self.verify(target, snapshot))

    def test_nested_function_equal_content_rebinding_rejected(self):
        captured = [175]
        def target():
            return captured
        payload = {"callbacks": (target,)}
        snapshot = self.freeze(payload)
        captured = list(captured)
        self.assertFalse(self.verify(payload, snapshot))

    def test_forged_fourth_identity_component_rejected(self):
        captured = [175]
        def target():
            return captured
        snapshot = self.freeze(target)
        entry = snapshot[2][-1][0]
        forged = (*entry[:3], list(captured))
        proof = (snapshot[0], snapshot[1],
                 (*snapshot[2][:-1], (forged,)))
        self.assertFalse(self.verify(target, proof))

    def test_incomplete_legacy_closure_entry_rejected(self):
        captured = [175]
        def target():
            return captured
        snapshot = self.freeze(target)
        entry = snapshot[2][-1][0]
        forged = (snapshot[0], snapshot[1],
                  (*snapshot[2][:-1], (entry[:3],)))
        self.assertFalse(self.verify(target, forged))

    def test_inplace_mutation_still_rejected(self):
        captured = [175]
        def target():
            return captured
        snapshot = self.freeze(target)
        captured.append(176)
        self.assertFalse(self.verify(target, snapshot))

    def test_valid_two_cell_closure_retained(self):
        left, right = [175], {"enabled": True}
        def target():
            return left, right
        snapshot = self.freeze(target)
        self.assertIsNotNone(snapshot)
        self.assertTrue(self.verify(target, snapshot))


class NestedClosureContainerGraphV176Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
            snapshot_container_identity_tree, verify_container_identity_tree)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree
        self.snapshot_graph = snapshot_container_identity_tree
        self.verify_graph = verify_container_identity_tree

    def test_unchanged_nested_containers_accepted(self):
        data = {"rows": [[176], {"ok": True}]}
        def target():
            return data
        snap = self.freeze(target)
        self.assertIsNotNone(snap)
        self.assertTrue(self.verify(target, snap))

    def test_nested_list_replacement_equal_content_rejected(self):
        data = {"rows": [[176]]}
        def target():
            return data
        snap = self.freeze(target)
        data["rows"][0] = list(data["rows"][0])
        self.assertFalse(self.verify(target, snap))

    def test_nested_dictionary_replacement_equal_content_rejected(self):
        data = [{"ok": 176}]
        def target():
            return data
        snap = self.freeze(target)
        data[0] = dict(data[0])
        self.assertFalse(self.verify(target, snap))

    def test_nested_tuple_replacement_equal_content_rejected(self):
        data = [([176],)]
        def target():
            return data
        snap = self.freeze(target)
        data[0] = tuple([data[0][0]])
        self.assertFalse(self.verify(target, snap))

    def test_shared_nested_alias_split_rejected(self):
        shared = [176]
        data = {"first": shared, "second": shared}
        def target():
            return data
        snap = self.freeze(target)
        self.assertIsNotNone(snap)
        data["second"] = list(shared)
        self.assertFalse(self.verify(target, snap))

    def test_inplace_scalar_mutation_still_rejected(self):
        data = {"values": [176]}
        def target():
            return data
        snap = self.freeze(target)
        data["values"][0] = 177
        self.assertFalse(self.verify(target, snap))

    def test_invalid_identity_proof_fails_closed(self):
        data = {"values": [176]}
        proof = self.snapshot_graph(data)
        self.assertTrue(self.verify_graph(data, proof))
        forged = (dict, dict(data), proof[2])
        self.assertFalse(self.verify_graph(data, forged))
        self.assertFalse(self.verify_graph(data, (dict, data, ())))

    def test_cycle_and_budget_fail_closed(self):
        data = []
        data.append(data)
        with self.assertRaises(ValueError):
            self.snapshot_graph(data)
        values = [[176], [176]]
        with self.assertRaises(ValueError):
            self.snapshot_graph(values, max_nodes=1)
        proof = self.snapshot_graph(values)
        self.assertFalse(self.verify_graph(values, proof, max_nodes=1))



class NestedFunctionMetadataIdentityGraphV177Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree

    def test_unchanged_nested_metadata_graph_accepted(self):
        def target(value=None, *, options=None):
            return value
        target.__defaults__ = ({"rows": [[177]]},)
        target.__kwdefaults__ = {"options": {"flags": [True]}}
        target.__annotations__ = {"value": {"types": ["safe"]}}
        target.metadata = {"notes": [177]}
        snap = self.freeze(target)
        self.assertIsNotNone(snap)
        self.assertTrue(self.verify(target, snap))

    def test_equal_nested_list_in_defaults_replacement_rejected(self):
        def target(value=None):
            return value
        target.__defaults__ = ({"rows": [[177]]},)
        snap = self.freeze(target)
        rows = target.__defaults__[0]["rows"]
        rows[0] = list(rows[0])
        self.assertFalse(self.verify(target, snap))

    def test_equal_nested_dict_in_keyword_defaults_replacement_rejected(self):
        def target(*, options=None):
            return options
        target.__kwdefaults__ = {"options": {"flags": [True]}}
        snap = self.freeze(target)
        root = target.__kwdefaults__
        root["options"] = dict(root["options"])
        self.assertFalse(self.verify(target, snap))

    def test_equal_nested_list_in_annotations_replacement_rejected(self):
        def target(value):
            return value
        target.__annotations__ = {"value": {"types": ["safe"]}}
        snap = self.freeze(target)
        target.__annotations__["value"]["types"] = list(
            target.__annotations__["value"]["types"])
        self.assertFalse(self.verify(target, snap))

    def test_equal_nested_tuple_in_function_attributes_replacement_rejected(self):
        def target():
            return 177
        target.metadata = {"items": ([177],)}
        snap = self.freeze(target)
        root = target.metadata
        root["items"] = tuple([root["items"][0]])
        self.assertFalse(self.verify(target, snap))

    def test_nested_function_metadata_replacement_rejected(self):
        def target(value=None):
            return value
        target.__defaults__ = ({"nested": [[177]]},)
        payload = {"callbacks": [target]}
        snap = self.freeze(payload)
        nested = target.__defaults__[0]["nested"]
        nested[0] = list(nested[0])
        self.assertFalse(self.verify(payload, snap))

    def test_existing_inplace_mutation_detection_retained(self):
        def target(value=None):
            return value
        target.__defaults__ = ([177],)
        snap = self.freeze(target)
        target.__defaults__[0].append(178)
        self.assertFalse(self.verify(target, snap))

    def test_forged_and_truncated_function_graph_proof_rejected(self):
        def target(value=None):
            return value
        target.__defaults__ = ([177],)
        snap = self.freeze(target)
        self.assertIsNotNone(snap)
        truncated = (snap[0], snap[1], snap[2][:-2] + (snap[2][-1],))
        self.assertFalse(self.verify(target, truncated))
        forged = list(snap[2])
        forged[14] = (tuple, tuple([177]), ())
        self.assertFalse(self.verify(target, (snap[0], snap[1], tuple(forged))))


class FunctionGlobalBindingIdentityV178Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
            snapshot_function_global_bindings, verify_function_global_bindings)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree
        self.snapshot_globals = snapshot_function_global_bindings
        self.verify_globals = verify_function_global_bindings

    @staticmethod
    def make_function(namespace, source="def target(): return TOKEN"):
        exec(source, namespace)
        return namespace["target"]

    def test_unchanged_global_binding_accepted(self):
        token = [178]
        namespace = {"TOKEN": token}
        fn = self.make_function(namespace)
        snapshot = self.freeze(fn)
        self.assertIsNotNone(snapshot)
        self.assertTrue(self.verify(fn, snapshot))

    def test_rebound_global_identity_rejected(self):
        namespace = {"TOKEN": [178]}
        fn = self.make_function(namespace)
        snapshot = self.freeze(fn)
        namespace["TOKEN"] = list(namespace["TOKEN"])
        self.assertFalse(self.verify(fn, snapshot))

    def test_deleted_global_binding_rejected(self):
        namespace = {"TOKEN": object()}
        fn = self.make_function(namespace)
        snapshot = self.freeze(fn)
        del namespace["TOKEN"]
        self.assertFalse(self.verify(fn, snapshot))

    def test_new_global_binding_rejected_when_previously_absent(self):
        namespace = {}
        fn = self.make_function(namespace)
        snapshot = self.freeze(fn)
        namespace["TOKEN"] = 178
        self.assertFalse(self.verify(fn, snapshot))

    def test_equal_content_global_dictionary_replacement_rejected(self):
        namespace = {"TOKEN": {"version": 178}}
        fn = self.make_function(namespace)
        snapshot = self.freeze(fn)
        namespace["TOKEN"] = dict(namespace["TOKEN"])
        self.assertFalse(self.verify(fn, snapshot))

    def test_nested_function_global_binding_replacement_rejected(self):
        namespace = {"TOKEN": [178]}
        fn = self.make_function(namespace)
        payload = {"callbacks": [fn]}
        snapshot = self.freeze(payload)
        namespace["TOKEN"] = list(namespace["TOKEN"])
        self.assertFalse(self.verify(payload, snapshot))

    def test_forged_and_missing_global_proofs_rejected(self):
        namespace = {"TOKEN": [178]}
        fn = self.make_function(namespace)
        proof = self.snapshot_globals(fn)
        self.assertTrue(self.verify_globals(fn, proof))
        self.assertFalse(self.verify_globals(fn, (namespace, ())))
        self.assertFalse(self.verify_globals(fn, (dict(namespace), proof[1])))
        self.assertFalse(self.verify_globals(fn, (namespace, (("TOKEN", True),))))

    def test_global_reference_budget_fails_closed(self):
        namespace = {"TOKEN": 178}
        fn = self.make_function(namespace)
        with self.assertRaises(ValueError):
            self.snapshot_globals(fn, max_names=0)
        proof = self.snapshot_globals(fn)
        self.assertTrue(self.verify_globals(fn, proof))


class GlobalFunctionCodeContinuityV179Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
            snapshot_function_global_bindings, verify_function_global_bindings)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree
        self.snapshot_globals = snapshot_function_global_bindings
        self.verify_globals = verify_function_global_bindings

    @staticmethod
    def make_target(namespace):
        exec("def target(): return GLOBAL_CALLBACK()", namespace)
        return namespace["target"]

    def test_unchanged_global_callback_code_accepted(self):
        def callback():
            return 179
        fn = self.make_target({"GLOBAL_CALLBACK": callback})
        snap = self.freeze(fn)
        self.assertIsNotNone(snap)
        self.assertTrue(self.verify(fn, snap))

    def test_inplace_global_callback_code_replacement_rejected(self):
        def callback():
            return 179
        def replacement():
            return 180
        fn = self.make_target({"GLOBAL_CALLBACK": callback})
        snap = self.freeze(fn)
        callback.__code__ = replacement.__code__
        self.assertFalse(self.verify(fn, snap))

    def test_global_callback_code_replacement_nested_rejected(self):
        def callback():
            return 179
        def replacement():
            return 180
        fn = self.make_target({"GLOBAL_CALLBACK": callback})
        payload = {"callbacks": [fn]}
        snap = self.freeze(payload)
        callback.__code__ = replacement.__code__
        self.assertFalse(self.verify(payload, snap))

    def test_function_binding_replacement_still_rejected(self):
        def callback():
            return 179
        def replacement():
            return 179
        fn = self.make_target({"GLOBAL_CALLBACK": callback})
        snap = self.freeze(fn)
        fn.__globals__["GLOBAL_CALLBACK"] = replacement
        self.assertFalse(self.verify(fn, snap))

    def test_global_nonfunction_reference_still_accepted(self):
        namespace = {"GLOBAL_CALLBACK": 179}
        fn = self.make_target(namespace)
        snap = self.freeze(fn)
        self.assertIsNotNone(snap)
        self.assertTrue(self.verify(fn, snap))

    def test_forged_code_proof_rejected(self):
        def callback():
            return 179
        def replacement():
            return 180
        fn = self.make_target({"GLOBAL_CALLBACK": callback})
        proof = self.snapshot_globals(fn)
        entry = proof[1][0]
        self.assertEqual(entry[0], "GLOBAL_CALLBACK")
        forged = (proof[0], ((entry[0], entry[1], entry[2],
                             replacement.__code__),))
        self.assertFalse(self.verify_globals(fn, forged))

    def test_truncated_legacy_binding_proof_rejected(self):
        def callback():
            return 179
        fn = self.make_target({"GLOBAL_CALLBACK": callback})
        proof = self.snapshot_globals(fn)
        entry = proof[1][0]
        truncated = (proof[0], (entry[:3],))
        self.assertFalse(self.verify_globals(fn, truncated))

    def test_absent_binding_still_checked(self):
        fn = self.make_target({})
        snap = self.freeze(fn)
        self.assertIsNotNone(snap)
        self.assertTrue(self.verify(fn, snap))
        fn.__globals__["GLOBAL_CALLBACK"] = lambda: 179
        self.assertFalse(self.verify(fn, snap))


class GlobalCallbackExecutionMetadataV180Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
            snapshot_function_global_bindings, verify_function_global_bindings)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree
        self.snapshot_globals = snapshot_function_global_bindings
        self.verify_globals = verify_function_global_bindings

    @staticmethod
    def referencing(callback):
        namespace = {"GLOBAL_CALLBACK": callback}
        exec("def target(): return GLOBAL_CALLBACK()", namespace)
        return namespace["target"]

    def test_unchanged_global_execution_metadata_accepted(self):
        def callback(value: int = 180, *, enabled=True):
            return value
        target = self.referencing(callback)
        snapshot = self.freeze(target)
        self.assertIsNotNone(snapshot)
        self.assertTrue(self.verify(target, snapshot))

    def test_positional_defaults_replacement_rejected(self):
        def callback(value=180):
            return value
        target = self.referencing(callback)
        snapshot = self.freeze(target)
        replacement = tuple([180])
        self.assertIsNot(replacement, callback.__defaults__)
        callback.__defaults__ = replacement
        self.assertFalse(self.verify(target, snapshot))

    def test_keyword_defaults_replacement_rejected(self):
        def callback(*, enabled=True):
            return enabled
        target = self.referencing(callback)
        snapshot = self.freeze(target)
        callback.__kwdefaults__ = dict(callback.__kwdefaults__)
        self.assertFalse(self.verify(target, snapshot))

    def test_annotations_dictionary_replacement_rejected(self):
        def callback(value: int) -> int:
            return value
        target = self.referencing(callback)
        snapshot = self.freeze(target)
        callback.__annotations__ = dict(callback.__annotations__)
        self.assertFalse(self.verify(target, snapshot))

    def test_referenced_global_function_nested_in_metadata_rejected(self):
        def callback(value=180):
            return value
        target = self.referencing(callback)
        payload = {"callbacks": [target]}
        snapshot = self.freeze(payload)
        callback.__defaults__ = tuple([180])
        self.assertFalse(self.verify(payload, snapshot))

    def test_nonfunction_global_binding_still_supported(self):
        namespace = {"GLOBAL_CALLBACK": 180}
        exec("def target(): return GLOBAL_CALLBACK", namespace)
        target = namespace["target"]
        snapshot = self.freeze(target)
        self.assertIsNotNone(snapshot)
        self.assertTrue(self.verify(target, snapshot))

    def test_truncated_legacy_global_binding_proof_rejected(self):
        def callback(value=180):
            return value
        target = self.referencing(callback)
        proof = self.snapshot_globals(target)
        entry = proof[1][0]
        self.assertEqual(len(entry), 8)
        self.assertFalse(self.verify_globals(target, (proof[0], (entry[:4],))))

    def test_global_code_replacement_remains_detected(self):
        def callback():
            return 180
        def replacement():
            return 181
        target = self.referencing(callback)
        snapshot = self.freeze(target)
        callback.__code__ = replacement.__code__
        self.assertFalse(self.verify(target, snapshot))


class GlobalCallbackNestedMetadataContinuityV181Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
            snapshot_function_global_bindings, verify_function_global_bindings)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree
        self.snapshot_globals = snapshot_function_global_bindings
        self.verify_globals = verify_function_global_bindings

    @staticmethod
    def referencing(callback):
        namespace = {"GLOBAL_CALLBACK": callback}
        exec("def target(): return GLOBAL_CALLBACK()", namespace)
        return namespace["target"]

    def test_unchanged_nested_callback_metadata_accepted(self):
        def callback(value=None, *, options=None):
            return value
        callback.__defaults__ = ({"rows": [181]},)
        callback.__kwdefaults__ = {"options": {"flags": [True]}}
        callback.__annotations__ = {"value": {"allowed": ["safe"]}}
        target = self.referencing(callback)
        snap = self.freeze(target)
        self.assertIsNotNone(snap)
        self.assertTrue(self.verify(target, snap))

    def test_inplace_positional_default_mutation_rejected(self):
        def callback(value=None):
            return value
        callback.__defaults__ = ([181],)
        target = self.referencing(callback)
        snap = self.freeze(target)
        callback.__defaults__[0].append(182)
        self.assertFalse(self.verify(target, snap))

    def test_inplace_keyword_default_mutation_rejected(self):
        def callback(*, options=None):
            return options
        callback.__kwdefaults__ = {"options": {"flags": [True]}}
        target = self.referencing(callback)
        snap = self.freeze(target)
        callback.__kwdefaults__["options"]["flags"].append(False)
        self.assertFalse(self.verify(target, snap))

    def test_inplace_annotation_mutation_rejected(self):
        def callback(value):
            return value
        callback.__annotations__ = {"value": {"types": ["original"]}}
        target = self.referencing(callback)
        snap = self.freeze(target)
        callback.__annotations__["value"]["types"][0] = "changed"
        self.assertFalse(self.verify(target, snap))

    def test_nested_function_reference_metadata_mutation_rejected(self):
        def callback(value=None):
            return value
        callback.__defaults__ = ({"items": [181]},)
        target = self.referencing(callback)
        payload = {"callbacks": [target]}
        snap = self.freeze(payload)
        callback.__defaults__[0]["items"][0] = 182
        self.assertFalse(self.verify(payload, snap))

    def test_unsupported_callback_metadata_fails_closed(self):
        import decimal
        def callback(value=None):
            return value
        callback.__defaults__ = (decimal.Decimal("1.81"),)
        target = self.referencing(callback)
        self.assertIsNone(self.freeze(target))

    def test_truncated_legacy_global_binding_proof_rejected(self):
        def callback(value=181):
            return value
        target = self.referencing(callback)
        proof = self.snapshot_globals(target)
        entry = proof[1][0]
        self.assertEqual(len(entry), 8)
        self.assertFalse(self.verify_globals(target, (proof[0], (entry[:7],))))

    def test_global_code_and_container_identity_controls_retained(self):
        def callback(value=181):
            return value
        def replacement(value=181):
            return value + 1
        target = self.referencing(callback)
        snap = self.freeze(target)
        callback.__code__ = replacement.__code__
        self.assertFalse(self.verify(target, snap))
        callback.__code__ = replacement.__code__
        callback.__defaults__ = tuple([181])
        self.assertFalse(self.verify(target, snap))


class GlobalCallbackNestedIdentityV182Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
            snapshot_global_callback_metadata_tree,
            verify_global_callback_metadata_tree)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree
        self.snapshot_callback = snapshot_global_callback_metadata_tree
        self.verify_callback = verify_global_callback_metadata_tree

    @staticmethod
    def referencing(callback):
        namespace = {"GLOBAL_CALLBACK": callback}
        exec("def target(): return GLOBAL_CALLBACK()", namespace)
        return namespace["target"]

    def test_unchanged_nested_callback_metadata_accepted(self):
        def callback(value=None, *, options=None):
            return value
        callback.__defaults__ = ({"rows": [[182]]},)
        callback.__kwdefaults__ = {"options": {"flags": [True]}}
        callback.__annotations__ = {"value": {"kinds": ["safe"]}}
        target = self.referencing(callback)
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify(target, proof))

    def test_equal_nested_list_in_defaults_replacement_rejected(self):
        def callback(value=None):
            return value
        callback.__defaults__ = ({"rows": [[182]]},)
        target = self.referencing(callback)
        proof = self.freeze(target)
        rows = callback.__defaults__[0]["rows"]
        rows[0] = list(rows[0])
        self.assertFalse(self.verify(target, proof))

    def test_equal_nested_dict_in_keyword_defaults_replacement_rejected(self):
        def callback(*, options=None):
            return options
        callback.__kwdefaults__ = {"options": {"flags": [True]}}
        target = self.referencing(callback)
        proof = self.freeze(target)
        options = callback.__kwdefaults__["options"]
        callback.__kwdefaults__["options"] = dict(options)
        self.assertFalse(self.verify(target, proof))

    def test_equal_nested_list_in_annotations_replacement_rejected(self):
        def callback(value):
            return value
        callback.__annotations__ = {"value": {"types": ["safe"]}}
        target = self.referencing(callback)
        proof = self.freeze(target)
        types_list = callback.__annotations__["value"]["types"]
        callback.__annotations__["value"]["types"] = list(types_list)
        self.assertFalse(self.verify(target, proof))

    def test_same_change_detected_in_nested_metadata(self):
        def callback(value=None):
            return value
        callback.__defaults__ = ({"flags": [[182]]},)
        target = self.referencing(callback)
        payload = {"callbacks": [target]}
        proof = self.freeze(payload)
        callback.__defaults__[0]["flags"][0] = [182]
        self.assertFalse(self.verify(payload, proof))

    def test_forged_or_truncated_graph_evidence_rejected(self):
        def callback(value=None):
            return value
        callback.__defaults__ = ([182],)
        proof = self.snapshot_callback(callback)
        self.assertTrue(self.verify_callback(callback, proof))
        self.assertFalse(self.verify_callback(callback, proof[0]))
        forged_graphs = (None, proof[1][1], proof[1][2])
        self.assertFalse(self.verify_callback(callback, (proof[0], forged_graphs)))

    def test_prior_inplace_mutation_protection_retained(self):
        def callback(value=None):
            return value
        callback.__defaults__ = ([182],)
        target = self.referencing(callback)
        proof = self.freeze(target)
        callback.__defaults__[0].append(183)
        self.assertFalse(self.verify(target, proof))

    def test_cycle_in_global_callback_metadata_fails_closed(self):
        def callback(value=None):
            return value
        cycle = []
        cycle.append(cycle)
        callback.__defaults__ = (cycle,)
        target = self.referencing(callback)
        self.assertIsNone(self.freeze(target))


class GlobalCallbackAttributeDictionaryV183Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
            snapshot_global_callback_metadata_tree,
            verify_global_callback_metadata_tree)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree
        self.snapshot_callback = snapshot_global_callback_metadata_tree
        self.verify_callback = verify_global_callback_metadata_tree

    @staticmethod
    def referencing(callback):
        namespace = {"GLOBAL_CALLBACK": callback}
        exec("def target(): return GLOBAL_CALLBACK()", namespace)
        return namespace["target"]

    def test_unchanged_global_callback_attributes_accepted(self):
        def callback():
            return 183
        callback.settings = {"enabled": [True]}
        target = self.referencing(callback)
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify(target, proof))

    def test_added_callback_attribute_rejected(self):
        def callback():
            return 183
        target = self.referencing(callback)
        proof = self.freeze(target)
        callback.new_flag = True
        self.assertFalse(self.verify(target, proof))

    def test_removed_callback_attribute_rejected(self):
        def callback():
            return 183
        callback.label = "before"
        target = self.referencing(callback)
        proof = self.freeze(target)
        del callback.label
        self.assertFalse(self.verify(target, proof))

    def test_equal_content_attribute_dictionary_replacement_rejected(self):
        def callback():
            return 183
        callback.settings = [183]
        target = self.referencing(callback)
        proof = self.freeze(target)
        old_dict = vars(callback)
        callback.__dict__ = dict(old_dict)
        self.assertIsNot(vars(callback), old_dict)
        self.assertFalse(self.verify(target, proof))

    def test_equal_content_nested_attribute_container_replacement_rejected(self):
        def callback():
            return 183
        callback.settings = {"items": [[183]]}
        target = self.referencing(callback)
        proof = self.freeze(target)
        callback.settings["items"][0] = list(callback.settings["items"][0])
        self.assertFalse(self.verify(target, proof))

    def test_inplace_nested_callback_attribute_mutation_rejected(self):
        def callback():
            return 183
        callback.settings = {"items": [183]}
        target = self.referencing(callback)
        payload = {"callbacks": [target]}
        proof = self.freeze(payload)
        callback.settings["items"].append(184)
        self.assertFalse(self.verify(payload, proof))

    def test_unsupported_callback_attribute_fails_closed(self):
        import decimal
        def callback():
            return 183
        callback.opaque = decimal.Decimal("1.83")
        target = self.referencing(callback)
        self.assertIsNone(self.freeze(target))

    def test_truncated_or_forged_callback_attribute_proof_rejected(self):
        def callback():
            return 183
        callback.settings = [183]
        proof = self.snapshot_callback(callback)
        self.assertEqual(len(proof), 8)
        self.assertTrue(self.verify_callback(callback, proof))
        self.assertFalse(self.verify_callback(callback, proof[:2]))
        forged = (*proof[:2], dict(vars(callback)), *proof[3:])
        self.assertFalse(self.verify_callback(callback, forged))


class GlobalCallbackIdentityLabelsV184Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
            snapshot_global_callback_metadata_tree,
            verify_global_callback_metadata_tree)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree
        self.snapshot_callback = snapshot_global_callback_metadata_tree
        self.verify_callback = verify_global_callback_metadata_tree

    @staticmethod
    def referencing(callback):
        namespace = {"GLOBAL_CALLBACK": callback}
        exec("def target(): return GLOBAL_CALLBACK()", namespace)
        return namespace["target"]

    def test_unchanged_callback_identity_labels_accepted(self):
        def callback():
            """original callback"""
            return 184
        target = self.referencing(callback)
        snap = self.freeze(target)
        self.assertIsNotNone(snap)
        self.assertTrue(self.verify(target, snap))

    def test_changed_name_rejected(self):
        def callback():
            return 184
        target = self.referencing(callback)
        snap = self.freeze(target)
        callback.__name__ = "redirected"
        self.assertFalse(self.verify(target, snap))

    def test_changed_qualname_rejected(self):
        def callback():
            return 184
        target = self.referencing(callback)
        snap = self.freeze(target)
        callback.__qualname__ = "Spoofed.callback"
        self.assertFalse(self.verify(target, snap))

    def test_changed_module_rejected(self):
        def callback():
            return 184
        target = self.referencing(callback)
        snap = self.freeze(target)
        callback.__module__ = "alternate.module"
        self.assertFalse(self.verify(target, snap))

    def test_changed_doc_rejected(self):
        def callback():
            """original"""
            return 184
        target = self.referencing(callback)
        snap = self.freeze(target)
        callback.__doc__ = "altered"
        self.assertFalse(self.verify(target, snap))

    def test_nested_function_callback_identity_change_rejected(self):
        def callback():
            return 184
        target = self.referencing(callback)
        payload = {"callbacks": [target]}
        snap = self.freeze(payload)
        callback.__name__ = "renamed"
        self.assertFalse(self.verify(payload, snap))

    def test_unsupported_identity_label_fails_closed(self):
        import decimal
        def callback():
            return 184
        callback.__doc__ = decimal.Decimal("1.84")
        target = self.referencing(callback)
        self.assertIsNone(self.freeze(target))

    def test_forged_and_legacy_label_proof_rejected(self):
        def callback():
            return 184
        proof = self.snapshot_callback(callback)
        self.assertEqual(len(proof), 8)
        self.assertTrue(self.verify_callback(callback, proof))
        self.assertFalse(self.verify_callback(callback, proof[:5]))
        forged = (*proof[:5], proof[5][:3])
        self.assertFalse(self.verify_callback(callback, forged))


class GlobalCallbackClosureContinuityV185Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
            snapshot_global_callback_metadata_tree,
            verify_global_callback_metadata_tree,
            snapshot_global_callback_closure)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree
        self.snapshot_callback = snapshot_global_callback_metadata_tree
        self.verify_callback = verify_global_callback_metadata_tree
        self.snapshot_closure = snapshot_global_callback_closure

    @staticmethod
    def referencing(callback):
        namespace = {"GLOBAL_CALLBACK": callback}
        exec("def target(): return GLOBAL_CALLBACK()", namespace)
        return namespace["target"]

    def test_unchanged_captured_callback_value_accepted(self):
        captured = [185]
        def callback():
            return captured
        target = self.referencing(callback)
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify(target, proof))

    def test_equal_content_closure_value_rebinding_rejected(self):
        captured = [185]
        def callback():
            return captured
        target = self.referencing(callback)
        proof = self.freeze(target)
        captured = list(captured)
        self.assertFalse(self.verify(target, proof))

    def test_inplace_captured_list_mutation_rejected(self):
        captured = [185]
        def callback():
            return captured
        target = self.referencing(callback)
        proof = self.freeze(target)
        captured.append(186)
        self.assertFalse(self.verify(target, proof))

    def test_equal_nested_container_substitution_rejected(self):
        captured = {"items": [[185]]}
        def callback():
            return captured
        target = self.referencing(callback)
        proof = self.freeze(target)
        captured["items"][0] = list(captured["items"][0])
        self.assertFalse(self.verify(target, proof))

    def test_nested_function_reference_captured_mutation_rejected(self):
        captured = {"items": [185]}
        def callback():
            return captured
        target = self.referencing(callback)
        payload = {"callbacks": [target]}
        proof = self.freeze(payload)
        captured["items"][0] = 186
        self.assertFalse(self.verify(payload, proof))

    def test_no_closure_still_accepted(self):
        def callback():
            return 185
        target = self.referencing(callback)
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify(target, proof))
        self.assertIsNone(self.snapshot_closure(callback))

    def test_forged_or_truncated_closure_proof_rejected(self):
        captured = [185]
        def callback():
            return captured
        target = self.referencing(callback)
        proof = self.snapshot_callback(callback)
        self.assertEqual(len(proof), 8)
        self.assertTrue(self.verify_callback(callback, proof))
        self.assertFalse(self.verify_callback(callback, proof[:6]))
        forged_entry = (*proof[6][0][:3], list(captured), proof[6][0][4])
        forged = (*proof[:6], (forged_entry,), proof[7])
        self.assertFalse(self.verify_callback(callback, forged))

    def test_empty_closure_cell_fails_closed(self):
        def outer():
            captured = 185
            def callback():
                return captured
            del captured
            return callback
        callback = outer()
        target = self.referencing(callback)
        self.assertIsNone(self.freeze(target))


class CallbackOwnGlobalBindingV186Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
            snapshot_global_callback_metadata_tree,
            verify_global_callback_metadata_tree,
            snapshot_callback_own_global_bindings,
            verify_callback_own_global_bindings)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree
        self.snapshot_callback = snapshot_global_callback_metadata_tree
        self.verify_callback = verify_global_callback_metadata_tree
        self.snapshot_globals = snapshot_callback_own_global_bindings
        self.verify_globals = verify_callback_own_global_bindings

    @staticmethod
    def referencing(callback):
        namespace = {"GLOBAL_CALLBACK": callback}
        exec("def target(): return GLOBAL_CALLBACK()", namespace)
        return namespace["target"]

    @staticmethod
    def create_callback(namespace):
        exec("def callback(): return TOKEN", namespace)
        return namespace["callback"]

    def test_unchanged_callback_global_binding_accepted(self):
        namespace = {"TOKEN": [186]}
        callback = self.create_callback(namespace)
        target = self.referencing(callback)
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify(target, proof))

    def test_equal_content_callback_global_rebinding_rejected(self):
        namespace = {"TOKEN": [186]}
        callback = self.create_callback(namespace)
        target = self.referencing(callback)
        proof = self.freeze(target)
        namespace["TOKEN"] = list(namespace["TOKEN"])
        self.assertFalse(self.verify(target, proof))

    def test_deleted_callback_global_binding_rejected(self):
        namespace = {"TOKEN": 186}
        callback = self.create_callback(namespace)
        target = self.referencing(callback)
        proof = self.freeze(target)
        del namespace["TOKEN"]
        self.assertFalse(self.verify(target, proof))

    def test_new_callback_global_binding_rejected(self):
        namespace = {}
        callback = self.create_callback(namespace)
        target = self.referencing(callback)
        proof = self.freeze(target)
        namespace["TOKEN"] = 186
        self.assertFalse(self.verify(target, proof))

    def test_callback_global_rebinding_inside_nested_metadata_rejected(self):
        namespace = {"TOKEN": {"version": 186}}
        callback = self.create_callback(namespace)
        target = self.referencing(callback)
        payload = {"callbacks": [target]}
        proof = self.freeze(payload)
        namespace["TOKEN"] = dict(namespace["TOKEN"])
        self.assertFalse(self.verify(payload, proof))

    def test_self_referential_global_binding_does_not_recurse(self):
        namespace = {}
        callback = self.create_callback(namespace)
        namespace["TOKEN"] = callback
        target = self.referencing(callback)
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify(target, proof))

    def test_forged_and_legacy_global_binding_proofs_rejected(self):
        namespace = {"TOKEN": [186]}
        callback = self.create_callback(namespace)
        proof = self.snapshot_callback(callback)
        self.assertEqual(len(proof), 8)
        self.assertTrue(self.verify_callback(callback, proof))
        self.assertFalse(self.verify_callback(callback, proof[:7]))
        global_proof = proof[7]
        self.assertFalse(self.verify_globals(callback, (dict(namespace), global_proof[1])))
        self.assertFalse(self.verify_globals(callback, (namespace, ())))

    def test_callback_global_name_budget_fail_closed(self):
        namespace = {"TOKEN": 186}
        callback = self.create_callback(namespace)
        with self.assertRaises(ValueError):
            self.snapshot_globals(callback, max_names=0)
        proof = self.snapshot_globals(callback)
        self.assertTrue(self.verify_globals(callback, proof))


class CallbackGlobalFunctionCodeV187Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
            snapshot_callback_own_global_bindings,
            verify_callback_own_global_bindings)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree
        self.snapshot_globals = snapshot_callback_own_global_bindings
        self.verify_globals = verify_callback_own_global_bindings

    @staticmethod
    def referencing(callback):
        namespace = {"GLOBAL_CALLBACK": callback}
        exec("def target(): return GLOBAL_CALLBACK()", namespace)
        return namespace["target"]

    @staticmethod
    def callback_with_dependency(dependency):
        namespace = {"DEPENDENCY": dependency}
        exec("def callback(): return DEPENDENCY()", namespace)
        return namespace["callback"]

    def test_unchanged_one_hop_function_code_accepted(self):
        def dependency():
            return 187
        target = self.referencing(self.callback_with_dependency(dependency))
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify(target, proof))

    def test_inplace_dependency_code_replacement_rejected(self):
        def dependency():
            return 187
        def replacement():
            return 188
        target = self.referencing(self.callback_with_dependency(dependency))
        proof = self.freeze(target)
        dependency.__code__ = replacement.__code__
        self.assertFalse(self.verify(target, proof))

    def test_equal_behavior_distinct_dependency_code_rejected(self):
        def dependency():
            return 187
        def replacement():
            return 187
        target = self.referencing(self.callback_with_dependency(dependency))
        proof = self.freeze(target)
        self.assertIsNot(dependency.__code__, replacement.__code__)
        dependency.__code__ = replacement.__code__
        self.assertFalse(self.verify(target, proof))

    def test_inplace_dependency_code_change_in_nested_payload_rejected(self):
        def dependency():
            return 187
        def replacement():
            return 188
        target = self.referencing(self.callback_with_dependency(dependency))
        payload = {"callbacks": [target]}
        proof = self.freeze(payload)
        dependency.__code__ = replacement.__code__
        self.assertFalse(self.verify(payload, proof))

    def test_nonfunction_dependency_binding_still_supported(self):
        namespace = {"DEPENDENCY": 187}
        exec("def callback(): return DEPENDENCY", namespace)
        callback = namespace["callback"]
        target = self.referencing(callback)
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify(target, proof))

    def test_dependency_binding_substitution_still_rejected(self):
        def dependency():
            return 187
        def replacement():
            return 187
        callback = self.callback_with_dependency(dependency)
        target = self.referencing(callback)
        proof = self.freeze(target)
        callback.__globals__["DEPENDENCY"] = replacement
        self.assertFalse(self.verify(target, proof))

    def test_legacy_and_forged_one_hop_proofs_rejected(self):
        def dependency():
            return 187
        def replacement():
            return 188
        callback = self.callback_with_dependency(dependency)
        proof = self.snapshot_globals(callback)
        self.assertTrue(self.verify_globals(callback, proof))
        entry = proof[1][0]
        self.assertEqual(len(entry), 8)
        self.assertFalse(self.verify_globals(callback, (proof[0], (entry[:3],))))
        forged = (proof[0], ((entry[0], entry[1], entry[2],
                              replacement.__code__, *entry[4:]),))
        self.assertFalse(self.verify_globals(callback, forged))

    def test_self_referential_dependency_does_not_recurse(self):
        namespace = {}
        exec("def callback(): return DEPENDENCY", namespace)
        callback = namespace["callback"]
        namespace["DEPENDENCY"] = callback
        target = self.referencing(callback)
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify(target, proof))


class CallbackGlobalFunctionExecutionMetadataV188Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
            snapshot_callback_own_global_bindings,
            verify_callback_own_global_bindings)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree
        self.snapshot_globals = snapshot_callback_own_global_bindings
        self.verify_globals = verify_callback_own_global_bindings

    @staticmethod
    def referencing(callback):
        namespace = {"GLOBAL_CALLBACK": callback}
        exec("def target(): return GLOBAL_CALLBACK()", namespace)
        return namespace["target"]

    @staticmethod
    def callback_with_dependency(dependency):
        namespace = {"DEPENDENCY": dependency}
        exec("def callback(): return DEPENDENCY()", namespace)
        return namespace["callback"]

    def test_unchanged_one_hop_metadata_accepted(self):
        def dependency(value: int = 188, *, enabled=True):
            return value
        target = self.referencing(self.callback_with_dependency(dependency))
        snap = self.freeze(target)
        self.assertIsNotNone(snap)
        self.assertTrue(self.verify(target, snap))

    def test_equal_content_positional_defaults_replacement_rejected(self):
        def dependency(value=188):
            return value
        target = self.referencing(self.callback_with_dependency(dependency))
        snap = self.freeze(target)
        replacement = tuple([188])
        self.assertIsNot(replacement, dependency.__defaults__)
        dependency.__defaults__ = replacement
        self.assertFalse(self.verify(target, snap))

    def test_keyword_defaults_dictionary_replacement_rejected(self):
        def dependency(*, enabled=True):
            return enabled
        target = self.referencing(self.callback_with_dependency(dependency))
        snap = self.freeze(target)
        dependency.__kwdefaults__ = dict(dependency.__kwdefaults__)
        self.assertFalse(self.verify(target, snap))

    def test_annotations_dictionary_replacement_rejected(self):
        def dependency(value: int) -> int:
            return value
        target = self.referencing(self.callback_with_dependency(dependency))
        snap = self.freeze(target)
        dependency.__annotations__ = dict(dependency.__annotations__)
        self.assertFalse(self.verify(target, snap))

    def test_nested_function_dependency_metadata_replacement_rejected(self):
        def dependency(value=188):
            return value
        target = self.referencing(self.callback_with_dependency(dependency))
        payload = {"callbacks": [target]}
        snap = self.freeze(payload)
        dependency.__defaults__ = tuple([188])
        self.assertFalse(self.verify(payload, snap))

    def test_nonfunction_dependency_still_accepted(self):
        namespace = {"DEPENDENCY": 188}
        exec("def callback(): return DEPENDENCY", namespace)
        target = self.referencing(namespace["callback"])
        snap = self.freeze(target)
        self.assertIsNotNone(snap)
        self.assertTrue(self.verify(target, snap))

    def test_forged_and_legacy_one_hop_proof_rejected(self):
        def dependency(value=188):
            return value
        callback = self.callback_with_dependency(dependency)
        proof = self.snapshot_globals(callback)
        entry = proof[1][0]
        self.assertEqual(len(entry), 8)
        self.assertTrue(self.verify_globals(callback, proof))
        self.assertFalse(self.verify_globals(callback, (proof[0], (entry[:4],))))
        forged = (proof[0], ((entry[0], entry[1], entry[2],
                              entry[3], tuple([188]), *entry[5:]),))
        self.assertFalse(self.verify_globals(callback, forged))

    def test_one_hop_code_identity_protection_retained(self):
        def dependency():
            return 188
        def replacement():
            return 189
        target = self.referencing(self.callback_with_dependency(dependency))
        snap = self.freeze(target)
        dependency.__code__ = replacement.__code__
        self.assertFalse(self.verify(target, snap))


class OneHopDependencyNestedMetadataV189Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
            snapshot_callback_own_global_bindings,
            verify_callback_own_global_bindings,
            snapshot_one_hop_dependency_metadata,
            verify_one_hop_dependency_metadata)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree
        self.snapshot_globals = snapshot_callback_own_global_bindings
        self.verify_globals = verify_callback_own_global_bindings
        self.snapshot_dependency = snapshot_one_hop_dependency_metadata
        self.verify_dependency = verify_one_hop_dependency_metadata

    @staticmethod
    def referencing(dependency):
        namespace = {"DEPENDENCY": dependency}
        exec("def callback(): return DEPENDENCY()", namespace)
        callback = namespace["callback"]
        outer_namespace = {"GLOBAL_CALLBACK": callback}
        exec("def target(): return GLOBAL_CALLBACK()", outer_namespace)
        return outer_namespace["target"]

    def test_unchanged_nested_metadata_accepted(self):
        def dependency(value=None, *, options=None):
            return value
        dependency.__defaults__ = ({"items": [[189]]},)
        dependency.__kwdefaults__ = {"options": {"flags": [True]}}
        dependency.__annotations__ = {"value": {"types": ["safe"]}}
        target = self.referencing(dependency)
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify(target, proof))

    def test_inplace_positional_default_mutation_rejected(self):
        def dependency(value=None):
            return value
        dependency.__defaults__ = ({"items": [189]},)
        target = self.referencing(dependency)
        proof = self.freeze(target)
        dependency.__defaults__[0]["items"].append(190)
        self.assertFalse(self.verify(target, proof))

    def test_equal_nested_list_substitution_rejected(self):
        def dependency(value=None):
            return value
        dependency.__defaults__ = ({"items": [[189]]},)
        target = self.referencing(dependency)
        proof = self.freeze(target)
        items = dependency.__defaults__[0]["items"]
        items[0] = list(items[0])
        self.assertFalse(self.verify(target, proof))

    def test_nested_keyword_default_dictionary_substitution_rejected(self):
        def dependency(*, options=None):
            return options
        dependency.__kwdefaults__ = {"options": {"flags": [True]}}
        target = self.referencing(dependency)
        proof = self.freeze(target)
        old = dependency.__kwdefaults__["options"]
        dependency.__kwdefaults__["options"] = dict(old)
        self.assertFalse(self.verify(target, proof))

    def test_annotation_content_change_rejected_inside_nested_payload(self):
        def dependency(value):
            return value
        dependency.__annotations__ = {"value": {"types": ["safe"]}}
        target = self.referencing(dependency)
        payload = {"callbacks": [target]}
        proof = self.freeze(payload)
        dependency.__annotations__["value"]["types"][0] = "unsafe"
        self.assertFalse(self.verify(payload, proof))

    def test_forged_and_legacy_one_hop_proof_rejected(self):
        def dependency(value=None):
            return value
        dependency.__defaults__ = ([189],)
        target = self.referencing(dependency)
        callback = target.__globals__["GLOBAL_CALLBACK"]
        proof = self.snapshot_globals(callback)
        entry = proof[1][0]
        self.assertEqual(len(entry), 8)
        self.assertTrue(self.verify_globals(callback, proof))
        self.assertFalse(self.verify_globals(callback, (proof[0], (entry[:7],))))
        forged = (*entry[:7], ((), ()))
        self.assertFalse(self.verify_globals(callback, (proof[0], (forged,))))

    def test_cyclic_dependency_metadata_fails_closed(self):
        def dependency(value=None):
            return value
        cycle = []
        cycle.append(cycle)
        dependency.__defaults__ = (cycle,)
        target = self.referencing(dependency)
        self.assertIsNone(self.freeze(target))

    def test_nonfunction_callback_dependency_still_supported(self):
        namespace = {"DEPENDENCY": 189}
        exec("def callback(): return DEPENDENCY", namespace)
        callback = namespace["callback"]
        outer = {"GLOBAL_CALLBACK": callback}
        exec("def target(): return GLOBAL_CALLBACK()", outer)
        target = outer["target"]
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify(target, proof))


class OneHopDependencyAttributeIntegrityV190Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
            snapshot_one_hop_dependency_metadata,
            verify_one_hop_dependency_metadata)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree
        self.snapshot_dependency = snapshot_one_hop_dependency_metadata
        self.verify_dependency = verify_one_hop_dependency_metadata

    @staticmethod
    def referencing(dependency):
        namespace = {"DEPENDENCY": dependency}
        exec("def callback(): return DEPENDENCY()", namespace)
        callback = namespace["callback"]
        outer = {"GLOBAL_CALLBACK": callback}
        exec("def target(): return GLOBAL_CALLBACK()", outer)
        return outer["target"]

    def test_unchanged_dependency_attributes_accepted(self):
        def dependency():
            return 190
        dependency.flags = {"enabled": [True]}
        target = self.referencing(dependency)
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify(target, proof))

    def test_added_dependency_attribute_rejected(self):
        def dependency():
            return 190
        target = self.referencing(dependency)
        proof = self.freeze(target)
        dependency.extra = "new"
        self.assertFalse(self.verify(target, proof))

    def test_removed_dependency_attribute_rejected(self):
        def dependency():
            return 190
        dependency.marker = "original"
        target = self.referencing(dependency)
        proof = self.freeze(target)
        del dependency.marker
        self.assertFalse(self.verify(target, proof))

    def test_replaced_equal_dependency_dict_rejected(self):
        def dependency():
            return 190
        dependency.flags = {"enabled": True}
        target = self.referencing(dependency)
        proof = self.freeze(target)
        old = vars(dependency)
        dependency.__dict__ = dict(old)
        self.assertIsNot(vars(dependency), old)
        self.assertFalse(self.verify(target, proof))

    def test_equal_nested_attribute_container_substitution_rejected(self):
        def dependency():
            return 190
        dependency.flags = {"items": [[190]]}
        target = self.referencing(dependency)
        proof = self.freeze(target)
        dependency.flags["items"][0] = list(dependency.flags["items"][0])
        self.assertFalse(self.verify(target, proof))

    def test_inplace_nested_attribute_change_rejected_inside_payload(self):
        def dependency():
            return 190
        dependency.flags = {"items": [190]}
        target = self.referencing(dependency)
        payload = {"callbacks": [target]}
        proof = self.freeze(payload)
        dependency.flags["items"].append(191)
        self.assertFalse(self.verify(payload, proof))

    def test_unsupported_dependency_attribute_fails_closed(self):
        import decimal
        def dependency():
            return 190
        dependency.opaque = decimal.Decimal("1.90")
        target = self.referencing(dependency)
        self.assertIsNone(self.freeze(target))

    def test_legacy_and_forged_dependency_attribute_proof_rejected(self):
        def dependency():
            return 190
        dependency.flags = [190]
        proof = self.snapshot_dependency(dependency)
        self.assertEqual(len(proof), 8)
        self.assertTrue(self.verify_dependency(dependency, proof))
        self.assertFalse(self.verify_dependency(dependency, proof[:2]))
        forged = (*proof[:2], dict(vars(dependency)), *proof[3:])
        self.assertFalse(self.verify_dependency(dependency, forged))


class OneHopDependencyIdentityLabelsV191Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
            snapshot_one_hop_dependency_metadata,
            verify_one_hop_dependency_metadata)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree
        self.snapshot_dependency = snapshot_one_hop_dependency_metadata
        self.verify_dependency = verify_one_hop_dependency_metadata

    @staticmethod
    def referencing(dependency):
        namespace = {"DEPENDENCY": dependency}
        exec("def callback(): return DEPENDENCY()", namespace)
        callback = namespace["callback"]
        outer = {"GLOBAL_CALLBACK": callback}
        exec("def target(): return GLOBAL_CALLBACK()", outer)
        return outer["target"]

    def test_unchanged_one_hop_labels_accepted(self):
        def dependency():
            """original"""
            return 191
        target = self.referencing(dependency)
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify(target, proof))

    def test_name_change_rejected(self):
        def dependency():
            return 191
        target = self.referencing(dependency)
        proof = self.freeze(target)
        dependency.__name__ = "redirected"
        self.assertFalse(self.verify(target, proof))

    def test_qualname_change_rejected(self):
        def dependency():
            return 191
        target = self.referencing(dependency)
        proof = self.freeze(target)
        dependency.__qualname__ = "Spoofed.dependency"
        self.assertFalse(self.verify(target, proof))

    def test_module_change_rejected(self):
        def dependency():
            return 191
        target = self.referencing(dependency)
        proof = self.freeze(target)
        dependency.__module__ = "other.namespace"
        self.assertFalse(self.verify(target, proof))

    def test_doc_change_rejected_in_nested_metadata(self):
        def dependency():
            """original"""
            return 191
        target = self.referencing(dependency)
        payload = {"callbacks": [target]}
        proof = self.freeze(payload)
        dependency.__doc__ = "rewritten"
        self.assertFalse(self.verify(payload, proof))

    def test_unsupported_identity_label_fails_closed(self):
        import decimal
        def dependency():
            return 191
        dependency.__doc__ = decimal.Decimal("1.91")
        target = self.referencing(dependency)
        self.assertIsNone(self.freeze(target))

    def test_legacy_and_forged_one_hop_label_proofs_rejected(self):
        def dependency():
            return 191
        proof = self.snapshot_dependency(dependency)
        self.assertEqual(len(proof), 8)
        self.assertTrue(self.verify_dependency(dependency, proof))
        self.assertFalse(self.verify_dependency(dependency, proof[:5]))
        forged = (*proof[:5], proof[5][:3], *proof[6:])
        self.assertFalse(self.verify_dependency(dependency, forged))

    def test_existing_attribute_protection_retained(self):
        def dependency():
            return 191
        dependency.flags = {"active": [True]}
        target = self.referencing(dependency)
        proof = self.freeze(target)
        dependency.flags["active"].append(False)
        self.assertFalse(self.verify(target, proof))


class OneHopDependencyClosureV192Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            freeze_factory_metadata_tree, verify_factory_metadata_tree,
            snapshot_one_hop_dependency_metadata,
            verify_one_hop_dependency_metadata)
        self.freeze = freeze_factory_metadata_tree
        self.verify = verify_factory_metadata_tree
        self.snapshot_dependency = snapshot_one_hop_dependency_metadata
        self.verify_dependency = verify_one_hop_dependency_metadata

    @staticmethod
    def referencing(dependency):
        namespace = {"DEPENDENCY": dependency}
        exec("def callback(): return DEPENDENCY()", namespace)
        callback = namespace["callback"]
        outer = {"GLOBAL_CALLBACK": callback}
        exec("def target(): return GLOBAL_CALLBACK()", outer)
        return outer["target"]

    def test_unchanged_captured_state_accepted(self):
        captured = [192]
        def dependency():
            return captured
        target = self.referencing(dependency)
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify(target, proof))

    def test_equal_content_captured_rebinding_rejected(self):
        captured = [192]
        def dependency():
            return captured
        target = self.referencing(dependency)
        proof = self.freeze(target)
        captured = list(captured)
        self.assertFalse(self.verify(target, proof))

    def test_inplace_captured_list_mutation_rejected(self):
        captured = [192]
        def dependency():
            return captured
        target = self.referencing(dependency)
        proof = self.freeze(target)
        captured.append(193)
        self.assertFalse(self.verify(target, proof))

    def test_equal_nested_container_substitution_rejected(self):
        captured = {"items": [[192]]}
        def dependency():
            return captured
        target = self.referencing(dependency)
        proof = self.freeze(target)
        captured["items"][0] = list(captured["items"][0])
        self.assertFalse(self.verify(target, proof))

    def test_nested_function_reference_captured_mutation_rejected(self):
        captured = {"values": [192]}
        def dependency():
            return captured
        target = self.referencing(dependency)
        payload = {"callbacks": [target]}
        proof = self.freeze(payload)
        captured["values"].append(193)
        self.assertFalse(self.verify(payload, proof))

    def test_dependency_without_closure_supported(self):
        def dependency():
            return 192
        target = self.referencing(dependency)
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify(target, proof))
        self.assertIsNone(self.snapshot_dependency(dependency)[6])

    def test_forged_and_legacy_closure_proofs_rejected(self):
        captured = [192]
        def dependency():
            return captured
        proof = self.snapshot_dependency(dependency)
        self.assertEqual(len(proof), 8)
        self.assertTrue(self.verify_dependency(dependency, proof))
        self.assertFalse(self.verify_dependency(dependency, proof[:6]))
        saved = proof[6][0]
        forged_entry = (saved[0], saved[1], saved[2], list(captured), saved[4])
        forged = (*proof[:6], (forged_entry,), proof[7])
        self.assertFalse(self.verify_dependency(dependency, forged))

    def test_empty_one_hop_closure_cell_fails_closed(self):
        def outer():
            captured = 192
            def dependency():
                return captured
            del captured
            return dependency
        target = self.referencing(outer())
        self.assertIsNone(self.freeze(target))



class OneHopLeafGlobalsV193Tests(unittest.TestCase):
    setUp = OneHopDependencyClosureV192Tests.setUp
    referencing = staticmethod(OneHopDependencyClosureV192Tests.referencing)

    def test_leaf_global_replacement_detected(self):
        namespace = {"VALUE": []}
        exec("def dependency(): return VALUE", namespace)
        target = self.referencing(namespace["dependency"])
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        self.assertTrue(self.verify(target, proof))
        namespace["VALUE"] = []
        self.assertFalse(self.verify(target, proof))

    def test_leaf_global_insertion_detected(self):
        namespace = {}
        exec("def dependency(): return VALUE", namespace)
        target = self.referencing(namespace["dependency"])
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        namespace["VALUE"] = None
        self.assertFalse(self.verify(target, proof))

    def test_leaf_global_removal_detected(self):
        namespace = {"VALUE": None}
        exec("def dependency(): return VALUE", namespace)
        target = self.referencing(namespace["dependency"])
        proof = self.freeze(target)
        self.assertIsNotNone(proof)
        del namespace["VALUE"]
        self.assertFalse(self.verify(target, proof))



class LeafGlobalInputBoundaryV194Tests(unittest.TestCase):
    def test_snapshot_rejects_nonfunction_without_attribute_access(self):
        from pp_recovery_strict_ci_runner import snapshot_leaf_global_bindings
        class Trap:
            def __getattribute__(self, name):
                raise AssertionError("unexpected attribute access")
        for value in (None, 42, Trap(), len):
            with self.subTest(kind=type(value)):
                with self.assertRaises(ValueError):
                    snapshot_leaf_global_bindings(value)

    def test_verifier_rejects_nonfunction_without_attribute_access(self):
        from pp_recovery_strict_ci_runner import verify_leaf_global_bindings
        class Trap:
            def __getattribute__(self, name):
                raise AssertionError("unexpected attribute access")
        for value in (None, 42, Trap(), len):
            with self.subTest(kind=type(value)):
                self.assertFalse(verify_leaf_global_bindings(value, ({}, (), {}, self.test_verifier_rejects_nonfunction_without_attribute_access.__code__, value)))

    def test_exact_function_still_accepted(self):
        from pp_recovery_strict_ci_runner import (
            snapshot_leaf_global_bindings, verify_leaf_global_bindings)
        namespace = {"VALUE": None}
        exec("def dependency(): return VALUE", namespace)
        fn = namespace["dependency"]
        self.assertTrue(verify_leaf_global_bindings(
            fn, snapshot_leaf_global_bindings(fn)))



class LeafBuiltinsFallbackV195Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            snapshot_leaf_global_bindings, verify_leaf_global_bindings)
        self.snapshot = snapshot_leaf_global_bindings
        self.verify = verify_leaf_global_bindings

    @staticmethod
    def make_leaf(builtins, **globals_):
        namespace = {"__builtins__": builtins, **globals_}
        exec("def dependency(): return VALUE", namespace)
        return namespace, namespace["dependency"]

    def test_unchanged_fallback(self):
        _, fn = self.make_leaf({"VALUE": object()})
        self.assertTrue(self.verify(fn, self.snapshot(fn)))

    def test_fallback_replacement(self):
        builtins = {"VALUE": []}
        _, fn = self.make_leaf(builtins)
        proof = self.snapshot(fn)
        builtins["VALUE"] = []
        self.assertFalse(self.verify(fn, proof))

    def test_fallback_removal(self):
        builtins = {"VALUE": None}
        _, fn = self.make_leaf(builtins)
        proof = self.snapshot(fn)
        del builtins["VALUE"]
        self.assertFalse(self.verify(fn, proof))

    def test_fallback_insertion(self):
        builtins = {}
        _, fn = self.make_leaf(builtins)
        proof = self.snapshot(fn)
        builtins["VALUE"] = None
        self.assertFalse(self.verify(fn, proof))

    def test_shadowed_fallback_not_effective(self):
        builtins = {"VALUE": object()}
        namespace, fn = self.make_leaf(builtins, VALUE=None)
        proof = self.snapshot(fn)
        builtins["VALUE"] = object()
        self.assertTrue(self.verify(fn, proof))
        del namespace["VALUE"]
        self.assertFalse(self.verify(fn, proof))

    def test_effective_builtins_not_reassigned_global_label(self):
        builtins = {"VALUE": object()}
        namespace, fn = self.make_leaf(builtins)
        proof = self.snapshot(fn)
        namespace["__builtins__"] = {"VALUE": object()}
        self.assertTrue(self.verify(fn, proof))
        builtins["VALUE"] = object()
        self.assertFalse(self.verify(fn, proof))

    def test_legacy_and_foreign_namespace_proofs_rejected(self):
        _, fn = self.make_leaf({"VALUE": None})
        proof = self.snapshot(fn)
        self.assertFalse(self.verify(fn, proof[:2]))
        self.assertFalse(self.verify(fn, (*proof[:2], dict(proof[2]), *proof[3:])))
        self.assertFalse(self.verify(fn, (proof[0], (proof[1][0][:3],), *proof[2:])))



class LeafExecutableCodeBindingV196Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            snapshot_leaf_global_bindings, verify_leaf_global_bindings)
        self.snapshot = snapshot_leaf_global_bindings
        self.verify = verify_leaf_global_bindings

    @staticmethod
    def make_leaf():
        namespace = {"VALUE": 196}
        exec("def dependency(): return VALUE", namespace)
        return namespace["dependency"]

    def test_exact_code_accepted(self):
        fn = self.make_leaf()
        proof = self.snapshot(fn)
        self.assertIs(proof[3], fn.__code__)
        self.assertTrue(self.verify(fn, proof))

    def test_equal_code_copy_rejected(self):
        fn = self.make_leaf()
        proof = self.snapshot(fn)
        fn.__code__ = fn.__code__.replace()
        self.assertEqual(fn.__code__.co_names, proof[3].co_names)
        self.assertFalse(self.verify(fn, proof))

    def test_changed_code_with_same_names_rejected(self):
        fn = self.make_leaf()
        proof = self.snapshot(fn)
        namespace = {}
        exec("def replacement(): return VALUE + 1", namespace)
        fn.__code__ = namespace["replacement"].__code__
        self.assertEqual(fn.__code__.co_names, proof[3].co_names)
        self.assertFalse(self.verify(fn, proof))

    def test_legacy_and_invalid_code_proofs_rejected(self):
        fn = self.make_leaf()
        proof = self.snapshot(fn)
        self.assertFalse(self.verify(fn, proof[:3]))
        self.assertFalse(self.verify(fn, (*proof[:3], None, proof[4])))
        self.assertFalse(self.verify(fn, (*proof[:3], fn.__code__.replace(), proof[4])))



class LeafFunctionInstanceBindingV197Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            snapshot_leaf_global_bindings, verify_leaf_global_bindings)
        self.snapshot = snapshot_leaf_global_bindings
        self.verify = verify_leaf_global_bindings

    def test_exact_instance_accepted(self):
        fn = LeafExecutableCodeBindingV196Tests.make_leaf()
        proof = self.snapshot(fn)
        self.assertIs(proof[4], fn)
        self.assertTrue(self.verify(fn, proof))

    def test_distinct_function_with_shared_code_and_namespace_rejected(self):
        fn = LeafExecutableCodeBindingV196Tests.make_leaf()
        clone = FunctionType(fn.__code__, fn.__globals__)
        self.assertIs(clone.__code__, fn.__code__)
        self.assertIs(clone.__globals__, fn.__globals__)
        self.assertIs(clone.__builtins__, fn.__builtins__)
        proof = self.snapshot(fn)
        self.assertFalse(self.verify(clone, proof))
        self.assertTrue(self.verify(clone, self.snapshot(clone)))

    def test_missing_and_foreign_function_evidence_rejected(self):
        fn = LeafExecutableCodeBindingV196Tests.make_leaf()
        proof = self.snapshot(fn)
        clone = FunctionType(fn.__code__, fn.__globals__)
        self.assertFalse(self.verify(fn, proof[:4]))
        self.assertFalse(self.verify(fn, (*proof[:4], None)))
        self.assertFalse(self.verify(fn, (*proof[:4], clone)))



class LeafListContinuityV198Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            snapshot_leaf_global_bindings, verify_leaf_global_bindings)
        self.snapshot = snapshot_leaf_global_bindings
        self.verify = verify_leaf_global_bindings

    @staticmethod
    def make_leaf(values, fallback=False):
        namespace = {"__builtins__": {"VALUE": values}} if fallback else {
            "VALUE": values}
        exec("def dependency(): return VALUE", namespace)
        return namespace["dependency"]

    def test_unchanged_list_accepted(self):
        fn = self.make_leaf([object(), object()])
        self.assertTrue(self.verify(fn, self.snapshot(fn)))

    def test_global_list_append_rejected(self):
        values = []
        fn = self.make_leaf(values)
        proof = self.snapshot(fn)
        values.append(None)
        self.assertFalse(self.verify(fn, proof))

    def test_equal_nested_element_replacement_rejected(self):
        values = [[]]
        fn = self.make_leaf(values)
        proof = self.snapshot(fn)
        values[0] = []
        self.assertFalse(self.verify(fn, proof))

    def test_builtin_list_reorder_rejected(self):
        values = [object(), object()]
        fn = self.make_leaf(values, fallback=True)
        proof = self.snapshot(fn)
        values.reverse()
        self.assertFalse(self.verify(fn, proof))

    def test_list_budget_rejected(self):
        fn = self.make_leaf([None] * 257)
        with self.assertRaises(ValueError):
            self.snapshot(fn)

    def test_legacy_and_missing_list_proof_rejected(self):
        fn = self.make_leaf([])
        proof = self.snapshot(fn)
        entry = proof[1][0]
        self.assertFalse(self.verify(
            fn, (proof[0], (entry[:5],), *proof[2:])))
        self.assertFalse(self.verify(
            fn, (proof[0], ((*entry[:5], None, *entry[6:]),), *proof[2:])))



class LeafDictionaryContinuityV200Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            snapshot_leaf_global_bindings, verify_leaf_global_bindings)
        self.snapshot = snapshot_leaf_global_bindings
        self.verify = verify_leaf_global_bindings

    def test_unchanged_dictionary_accepted(self):
        fn = LeafListContinuityV198Tests.make_leaf({"key": []})
        self.assertTrue(self.verify(fn, self.snapshot(fn)))

    def test_dictionary_insertion_rejected(self):
        values = {}
        fn = LeafListContinuityV198Tests.make_leaf(values)
        proof = self.snapshot(fn)
        values["key"] = None
        self.assertFalse(self.verify(fn, proof))

    def test_dictionary_removal_rejected(self):
        values = {"key": None}
        fn = LeafListContinuityV198Tests.make_leaf(values)
        proof = self.snapshot(fn)
        del values["key"]
        self.assertFalse(self.verify(fn, proof))

    def test_equal_value_replacement_rejected(self):
        values = {"key": []}
        fn = LeafListContinuityV198Tests.make_leaf(values, fallback=True)
        proof = self.snapshot(fn)
        values["key"] = []
        self.assertFalse(self.verify(fn, proof))

    def test_dictionary_order_rejected(self):
        values = {"a": None, "b": None}
        fn = LeafListContinuityV198Tests.make_leaf(values)
        proof = self.snapshot(fn)
        values["a"] = values.pop("a")
        self.assertFalse(self.verify(fn, proof))

    def test_dictionary_key_identity_without_equality_hooks(self):
        class Key:
            def __hash__(self):
                return 1
            def __eq__(self, other):
                raise AssertionError("unexpected key equality")
        key = Key()
        values = {key: None}
        fn = LeafListContinuityV198Tests.make_leaf(values)
        proof = self.snapshot(fn)
        self.assertTrue(self.verify(fn, proof))
        values.clear()
        values[Key()] = None
        self.assertFalse(self.verify(fn, proof))

    def test_shared_container_budget(self):
        namespace = {"A": [None] * 128, "B": dict.fromkeys(range(128))}
        exec("def dependency(): return A, B", namespace)
        fn = namespace["dependency"]
        self.assertTrue(self.verify(fn, self.snapshot(fn)))
        namespace["B"][128] = None
        with self.assertRaises(ValueError):
            self.snapshot(fn)

    def test_malformed_dictionary_proof_rejected(self):
        fn = LeafListContinuityV198Tests.make_leaf({"a": None})
        proof = self.snapshot(fn)
        entry = proof[1][0]
        for invalid in (entry[:6], (*entry[:6], None, entry[7]),
                        (*entry[:6], (("a",),), entry[7])):
            self.assertFalse(self.verify(
                fn, (proof[0], (invalid,), *proof[2:])))



class LeafNestedContainerV201Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            snapshot_leaf_global_bindings, verify_leaf_global_bindings)
        self.snapshot = snapshot_leaf_global_bindings
        self.verify = verify_leaf_global_bindings

    def test_unchanged_nested_containers(self):
        fn = LeafListContinuityV198Tests.make_leaf({"key": ([None],)})
        self.assertTrue(self.verify(fn, self.snapshot(fn)))

    def test_nested_list_mutation(self):
        value = {"key": [None]}
        fn = LeafListContinuityV198Tests.make_leaf(value)
        proof = self.snapshot(fn)
        value["key"].append(None)
        self.assertFalse(self.verify(fn, proof))

    def test_nested_dict_mutation_through_tuple(self):
        value = ({"key": None},)
        fn = LeafListContinuityV198Tests.make_leaf(value, fallback=True)
        proof = self.snapshot(fn)
        value[0]["key"] = object()
        self.assertFalse(self.verify(fn, proof))

    def test_cycles_rejected(self):
        value = []
        value.append(value)
        fn = LeafListContinuityV198Tests.make_leaf(value)
        with self.assertRaises(ValueError):
            self.snapshot(fn)

    def test_nested_budget_rejected(self):
        fn = LeafListContinuityV198Tests.make_leaf([[None] * 256])
        with self.assertRaises(ValueError):
            self.snapshot(fn)

    def test_nested_depth_rejected(self):
        value = []
        for _ in range(9):
            value = [value]
        fn = LeafListContinuityV198Tests.make_leaf(value)
        with self.assertRaises(ValueError):
            self.snapshot(fn)

    def test_missing_nested_proof_rejected(self):
        fn = LeafListContinuityV198Tests.make_leaf([[]])
        proof = self.snapshot(fn)
        entry = proof[1][0]
        self.assertFalse(self.verify(
            fn, (proof[0], (entry[:7],), *proof[2:])))
        self.assertFalse(self.verify(
            fn, (proof[0], ((*entry[:7], None),), *proof[2:])))



class LeafCumulativeBudgetV202Tests(unittest.TestCase):
    def setUp(self):
        from pp_recovery_strict_ci_runner import (
            snapshot_leaf_global_bindings, verify_leaf_global_bindings)
        self.snapshot = snapshot_leaf_global_bindings
        self.verify = verify_leaf_global_bindings

    def test_exact_nested_limit(self):
        fn = LeafListContinuityV198Tests.make_leaf([[None] * 255])
        self.assertTrue(self.verify(fn, self.snapshot(fn)))

    def test_shared_nested_budget_across_bindings(self):
        namespace = {"A": [[None] * 127], "B": ({"k": [None] * 126},)}
        exec("def dependency(): return A, B", namespace)
        fn = namespace["dependency"]
        self.assertTrue(self.verify(fn, self.snapshot(fn)))
        namespace["B"][0]["k"].append(None)
        with self.assertRaises(ValueError):
            self.snapshot(fn)

    def test_aliases_charged_per_path(self):
        shared = [None] * 127
        fn = LeafListContinuityV198Tests.make_leaf([shared, shared])
        self.assertTrue(self.verify(fn, self.snapshot(fn)))
        shared.append(None)
        with self.assertRaises(ValueError):
            self.snapshot(fn)

    def test_shallow_evidence_matches_nested_snapshot(self):
        value = {"k": [None]}
        fn = LeafListContinuityV198Tests.make_leaf(value)
        proof = self.snapshot(fn)
        entry = proof[1][0]
        self.assertIs(entry[6][0][0], entry[7][1][0][0])
        self.assertIs(entry[6][0][1], entry[7][1][0][1])
        self.assertTrue(self.verify(fn, proof))



class LeafSnapshotRevalidationV203Tests(unittest.TestCase):
    def setUp(self):
        import pp_recovery_strict_ci_runner as runner
        self.runner = runner
        # These historical tests instrument verifier behavior deliberately.
        # Baseline enforcement is exercised separately by V208 tests.
        baseline_patch = patch.object(runner, "verify_leaf_verifier_baseline",
                                      return_value=True)
        baseline_patch.start()
        self.addCleanup(baseline_patch.stop)
        integrity_patch = patch.object(runner, "_leaf_baseline_intact",
                                       return_value=True)
        integrity_patch.start()
        self.addCleanup(integrity_patch.stop)
        continuity_patch = patch.object(runner, "_leaf_anchor_continuity_intact",
                                        return_value=True)
        continuity_patch.start()
        self.addCleanup(continuity_patch.stop)

    def test_completed_snapshot_revalidated(self):
        fn = LeafListContinuityV198Tests.make_leaf([None])
        with patch.object(self.runner, "verify_leaf_global_bindings",
                          wraps=self.runner.verify_leaf_global_bindings) as verify:
            proof = self.runner.snapshot_leaf_global_bindings(fn)
            verify.assert_called_once_with(fn, proof)

    def test_reference_change_during_capture_rejected(self):
        value = [None]
        fn = LeafListContinuityV198Tests.make_leaf(value)
        original = self.runner.snapshot_leaf_nested_containers
        def change(item, budget, active, depth=0):
            proof = original(item, budget, active, depth)
            if depth == 0:
                fn.__globals__["VALUE"] = list(value)
            return proof
        with patch.object(self.runner, "snapshot_leaf_nested_containers",
                          side_effect=change):
            with self.assertRaises(ValueError):
                self.runner.snapshot_leaf_global_bindings(fn)

    def test_nested_change_during_capture_rejected(self):
        value = [[None]]
        fn = LeafListContinuityV198Tests.make_leaf(value)
        original = self.runner.snapshot_leaf_nested_containers
        def change(item, budget, active, depth=0):
            proof = original(item, budget, active, depth)
            if depth == 0:
                value[0].append(None)
            return proof
        with patch.object(self.runner, "snapshot_leaf_nested_containers",
                          side_effect=change):
            with self.assertRaises(ValueError):
                self.runner.snapshot_leaf_global_bindings(fn)

    def test_fallback_change_during_capture_rejected(self):
        value = [None]
        fn = LeafListContinuityV198Tests.make_leaf(value, fallback=True)
        original = self.runner.snapshot_leaf_nested_containers
        def change(item, budget, active, depth=0):
            proof = original(item, budget, active, depth)
            if depth == 0:
                fn.__builtins__["VALUE"] = list(value)
            return proof
        with patch.object(self.runner, "snapshot_leaf_nested_containers",
                          side_effect=change):
            with self.assertRaises(ValueError):
                self.runner.snapshot_leaf_global_bindings(fn)

    def test_failed_final_verification_rejects_snapshot(self):
        fn = LeafListContinuityV198Tests.make_leaf([None])
        with patch.object(self.runner, "verify_leaf_global_bindings",
                          return_value=False):
            with self.assertRaises(ValueError):
                self.runner.snapshot_leaf_global_bindings(fn)



class LeafIndependentEvidenceV204Tests(unittest.TestCase):
    def setUp(self):
        import pp_recovery_strict_ci_runner as runner
        self.runner = runner
        # These historical tests instrument verifier behavior deliberately.
        # Baseline enforcement is exercised separately by V208 tests.
        baseline_patch = patch.object(runner, "verify_leaf_verifier_baseline",
                                      return_value=True)
        baseline_patch.start()
        self.addCleanup(baseline_patch.stop)
        integrity_patch = patch.object(runner, "_leaf_baseline_intact",
                                       return_value=True)
        integrity_patch.start()
        self.addCleanup(integrity_patch.stop)
        continuity_patch = patch.object(runner, "_leaf_anchor_continuity_intact",
                                        return_value=True)
        continuity_patch.start()
        self.addCleanup(continuity_patch.stop)

    def test_independent_verifier_accepts_valid_nested_evidence(self):
        fn = LeafListContinuityV198Tests.make_leaf({"k": ([None],)})
        proof = self.runner.snapshot_leaf_global_bindings(fn)
        self.assertTrue(self.runner.independently_verify_leaf_evidence(fn, proof))

    def test_independent_verifier_detects_mutation(self):
        value = {"k": [None]}
        fn = LeafListContinuityV198Tests.make_leaf(value)
        proof = self.runner.snapshot_leaf_global_bindings(fn)
        value["k"].append(None)
        self.assertFalse(self.runner.independently_verify_leaf_evidence(fn, proof))

    def test_independent_verifier_rejects_malformed_shallow_evidence(self):
        fn = LeafListContinuityV198Tests.make_leaf([None])
        proof = self.runner.snapshot_leaf_global_bindings(fn)
        entry = proof[1][0]
        forged = (*entry[:5], (object(),), *entry[6:])
        self.assertFalse(self.runner.independently_verify_leaf_evidence(
            fn, (proof[0], (forged,), *proof[2:])))

    def test_primary_verifier_false_accept_does_not_bypass_second_path(self):
        value = [None]
        fn = LeafListContinuityV198Tests.make_leaf(value)
        def accept_and_mutate(dependency, proof):
            value.append(None)
            return True
        with patch.object(self.runner, "verify_leaf_global_bindings",
                          side_effect=accept_and_mutate):
            with self.assertRaises(ValueError):
                self.runner.snapshot_leaf_global_bindings(fn)

    def test_independent_rejection_blocks_snapshot(self):
        fn = LeafListContinuityV198Tests.make_leaf([None])
        with patch.object(self.runner, "independently_verify_leaf_evidence",
                          return_value=False):
            with self.assertRaises(ValueError):
                self.runner.snapshot_leaf_global_bindings(fn)



class LeafEvidenceLifecycleV205Tests(unittest.TestCase):
    def setUp(self):
        import pp_recovery_strict_ci_runner as runner
        self.runner = runner
        # These historical tests instrument verifier behavior deliberately.
        # Baseline enforcement is exercised separately by V208 tests.
        baseline_patch = patch.object(runner, "verify_leaf_verifier_baseline",
                                      return_value=True)
        baseline_patch.start()
        self.addCleanup(baseline_patch.stop)
        integrity_patch = patch.object(runner, "_leaf_baseline_intact",
                                       return_value=True)
        integrity_patch.start()
        self.addCleanup(integrity_patch.stop)
        continuity_patch = patch.object(runner, "_leaf_anchor_continuity_intact",
                                        return_value=True)
        continuity_patch.start()
        self.addCleanup(continuity_patch.stop)

    def test_dependency_reverification_requires_both_paths(self):
        fn = LeafListContinuityV198Tests.make_leaf([None])
        proof = self.runner.snapshot_one_hop_dependency_metadata(fn)
        with patch.object(self.runner, "verify_leaf_global_bindings",
                          wraps=self.runner.verify_leaf_global_bindings) as primary:
            with patch.object(self.runner, "independently_verify_leaf_evidence",
                              wraps=self.runner.independently_verify_leaf_evidence) as second:
                self.assertTrue(self.runner.verify_one_hop_dependency_metadata(fn, proof))
                primary.assert_called_once_with(fn, proof[7])
                second.assert_called_once_with(fn, proof[7])

    def test_secondary_rejection_after_snapshot_blocks_dependency(self):
        fn = LeafListContinuityV198Tests.make_leaf([None])
        proof = self.runner.snapshot_one_hop_dependency_metadata(fn)
        with patch.object(self.runner, "independently_verify_leaf_evidence",
                          return_value=False):
            self.assertFalse(self.runner.verify_one_hop_dependency_metadata(fn, proof))

    def test_primary_false_accept_after_snapshot_cannot_bypass_secondary(self):
        value = [None]
        fn = LeafListContinuityV198Tests.make_leaf(value)
        proof = self.runner.snapshot_one_hop_dependency_metadata(fn)
        value.append(None)
        with patch.object(self.runner, "verify_leaf_global_bindings",
                          return_value=True):
            self.assertFalse(self.runner.verify_one_hop_dependency_metadata(fn, proof))

    def test_primary_rejection_blocks_dependency_even_if_secondary_accepts(self):
        fn = LeafListContinuityV198Tests.make_leaf([None])
        proof = self.runner.snapshot_one_hop_dependency_metadata(fn)
        with patch.object(self.runner, "verify_leaf_global_bindings",
                          return_value=False):
            with patch.object(self.runner, "independently_verify_leaf_evidence",
                              return_value=True):
                self.assertFalse(self.runner.verify_one_hop_dependency_metadata(fn, proof))



class LeafVerificationGatewayV206Tests(unittest.TestCase):
    def setUp(self):
        import pp_recovery_strict_ci_runner as runner
        self.runner = runner
        # These historical tests instrument verifier behavior deliberately.
        # Baseline enforcement is exercised separately by V208 tests.
        baseline_patch = patch.object(runner, "verify_leaf_verifier_baseline",
                                      return_value=True)
        baseline_patch.start()
        self.addCleanup(baseline_patch.stop)
        integrity_patch = patch.object(runner, "_leaf_baseline_intact",
                                       return_value=True)
        integrity_patch.start()
        self.addCleanup(integrity_patch.stop)
        continuity_patch = patch.object(runner, "_leaf_anchor_continuity_intact",
                                        return_value=True)
        continuity_patch.start()
        self.addCleanup(continuity_patch.stop)
        self.fn = LeafListContinuityV198Tests.make_leaf([None])
        self.proof = runner.snapshot_leaf_global_bindings(self.fn)

    def test_exact_boolean_success(self):
        self.assertIs(self.runner.verify_leaf_evidence_gateway(
            self.fn, self.proof), True)

    def test_primary_truthy_nonboolean_rejected_without_coercion(self):
        class Trap:
            def __bool__(self):
                raise AssertionError("unexpected truth coercion")
        for value in (1, "yes", Trap(), None):
            with self.subTest(kind=type(value)):
                with patch.object(self.runner, "verify_leaf_global_bindings",
                                  return_value=value):
                    with patch.object(self.runner, "independently_verify_leaf_evidence") as second:
                        self.assertIs(self.runner.verify_leaf_evidence_gateway(
                            self.fn, self.proof), False)
                        second.assert_not_called()

    def test_secondary_truthy_nonboolean_rejected(self):
        for value in (1, "yes", None):
            with patch.object(self.runner, "independently_verify_leaf_evidence",
                              return_value=value):
                self.assertIs(self.runner.verify_leaf_evidence_gateway(
                    self.fn, self.proof), False)

    def test_verifier_exceptions_fail_closed(self):
        for name in ("verify_leaf_global_bindings", "independently_verify_leaf_evidence"):
            with self.subTest(verifier=name):
                with patch.object(self.runner, name, side_effect=RuntimeError("test")):
                    self.assertIs(self.runner.verify_leaf_evidence_gateway(
                        self.fn, self.proof), False)
                    with self.assertRaises(ValueError):
                        self.runner.snapshot_leaf_global_bindings(self.fn)

    def test_dependency_exception_rejected(self):
        proof = self.runner.snapshot_one_hop_dependency_metadata(self.fn)
        with patch.object(self.runner, "independently_verify_leaf_evidence",
                          side_effect=ValueError("test")):
            self.assertFalse(self.runner.verify_one_hop_dependency_metadata(
                self.fn, proof))

    def test_process_control_exception_not_swallowed(self):
        with patch.object(self.runner, "verify_leaf_global_bindings",
                          side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.runner.verify_leaf_evidence_gateway(self.fn, self.proof)



class LeafGatewayContinuityV207Tests(unittest.TestCase):
    def setUp(self):
        import pp_recovery_strict_ci_runner as runner
        self.runner = runner
        # These historical tests instrument verifier behavior deliberately.
        # Baseline enforcement is exercised separately by V208 tests.
        baseline_patch = patch.object(runner, "verify_leaf_verifier_baseline",
                                      return_value=True)
        baseline_patch.start()
        self.addCleanup(baseline_patch.stop)
        integrity_patch = patch.object(runner, "_leaf_baseline_intact",
                                       return_value=True)
        integrity_patch.start()
        self.addCleanup(integrity_patch.stop)
        continuity_patch = patch.object(runner, "_leaf_anchor_continuity_intact",
                                        return_value=True)
        continuity_patch.start()
        self.addCleanup(continuity_patch.stop)
        self.fn = LeafListContinuityV198Tests.make_leaf([None])
        self.proof = runner.snapshot_leaf_global_bindings(self.fn)

    def test_primary_changes_secondary_reference(self):
        runner = self.runner
        def primary(dependency, proof):
            runner.independently_verify_leaf_evidence = lambda *_: True
            return True
        with patch.object(runner, "verify_leaf_global_bindings", primary):
            with patch.object(runner, "independently_verify_leaf_evidence",
                              wraps=runner.independently_verify_leaf_evidence) as second:
                self.assertFalse(runner.verify_leaf_evidence_gateway(self.fn, self.proof))
                second.assert_not_called()

    def test_secondary_changes_primary_reference(self):
        runner = self.runner
        def secondary(dependency, proof):
            runner.verify_leaf_global_bindings = lambda *_: True
            return True
        with patch.object(runner, "verify_leaf_global_bindings",
                          wraps=runner.verify_leaf_global_bindings):
            with patch.object(runner, "independently_verify_leaf_evidence", secondary):
                self.assertFalse(runner.verify_leaf_evidence_gateway(self.fn, self.proof))

    def test_secondary_code_change_detected(self):
        runner = self.runner
        def secondary(dependency, proof):
            return True
        def primary(dependency, proof):
            secondary.__code__ = secondary.__code__.replace()
            return True
        with patch.object(runner, "verify_leaf_global_bindings", primary):
            with patch.object(runner, "independently_verify_leaf_evidence", secondary):
                self.assertFalse(runner.verify_leaf_evidence_gateway(self.fn, self.proof))

    def test_same_callable_for_both_paths_rejected(self):
        def accept(dependency, proof):
            return True
        with patch.object(self.runner, "verify_leaf_global_bindings", accept):
            with patch.object(self.runner, "independently_verify_leaf_evidence", accept):
                self.assertFalse(self.runner.verify_leaf_evidence_gateway(self.fn, self.proof))

    def test_unchanged_real_verifiers_accepted(self):
        self.assertIs(self.runner.verify_leaf_evidence_gateway(self.fn, self.proof), True)



class LeafVerifierBaselineV208Tests(unittest.TestCase):
    def setUp(self):
        import pp_recovery_strict_ci_runner as runner
        self.runner = runner
        self.fn = LeafListContinuityV198Tests.make_leaf([None])
        self.proof = runner.snapshot_leaf_global_bindings(self.fn)

    def test_original_verifiers_accepted(self):
        self.assertTrue(self.runner.verify_leaf_evidence_gateway(self.fn, self.proof))

    def test_preexisting_primary_substitution_rejected_without_call(self):
        calls = []
        def substitute(*args):
            calls.append(args)
            return True
        with patch.object(self.runner, "verify_leaf_global_bindings", substitute):
            self.assertFalse(self.runner.verify_leaf_evidence_gateway(self.fn, self.proof))
        self.assertEqual(calls, [])

    def test_preexisting_secondary_substitution_rejected(self):
        calls = []
        def substitute(*args):
            calls.append(args)
            return True
        with patch.object(self.runner, "independently_verify_leaf_evidence", substitute):
            self.assertFalse(self.runner.verify_leaf_evidence_gateway(self.fn, self.proof))
        self.assertEqual(calls, [])

    def test_preexisting_code_copy_rejected(self):
        verifier = self.runner.verify_leaf_global_bindings
        original = verifier.__code__
        try:
            verifier.__code__ = original.replace()
            self.assertFalse(self.runner.verify_leaf_evidence_gateway(self.fn, self.proof))
        finally:
            verifier.__code__ = original

    def test_nonfunction_callable_rejected(self):
        with patch.object(self.runner, "verify_leaf_global_bindings") as substitute:
            substitute.return_value = True
            self.assertFalse(self.runner.verify_leaf_evidence_gateway(self.fn, self.proof))
            substitute.assert_not_called()

    def test_malformed_baseline_rejected(self):
        with patch.object(self.runner, "_LEAF_VERIFIER_BASELINE", ()):
            self.assertFalse(self.runner.verify_leaf_evidence_gateway(self.fn, self.proof))



class LeafBaselineSelfIntegrityV209Tests(unittest.TestCase):
    def setUp(self):
        import pp_recovery_strict_ci_runner as runner
        self.runner = runner
        self.fn = LeafListContinuityV198Tests.make_leaf([None])
        self.proof = runner.snapshot_leaf_global_bindings(self.fn)

    def test_original_baseline_accepted(self):
        self.assertIs(self.runner.verify_leaf_evidence_gateway(
            self.fn, self.proof), True)

    def test_equal_baseline_tuple_replacement_rejected(self):
        original = self.runner._LEAF_VERIFIER_BASELINE
        replacement = tuple(list(original))
        self.assertIsNot(replacement, original)
        with patch.object(self.runner, "_LEAF_VERIFIER_BASELINE", replacement):
            self.assertFalse(self.runner.verify_leaf_evidence_gateway(
                self.fn, self.proof))

    def test_checker_replacement_rejected_without_call(self):
        with patch.object(self.runner, "verify_leaf_verifier_baseline",
                          return_value=True) as substitute:
            self.assertFalse(self.runner.verify_leaf_evidence_gateway(
                self.fn, self.proof))
            substitute.assert_not_called()

    def test_checker_code_copy_rejected(self):
        checker = self.runner.verify_leaf_verifier_baseline
        original = checker.__code__
        try:
            checker.__code__ = original.replace()
            self.assertFalse(self.runner.verify_leaf_evidence_gateway(
                self.fn, self.proof))
        finally:
            checker.__code__ = original

    def test_coordinated_baseline_and_verifier_replacement_rejected(self):
        def primary(*args):
            return True
        def secondary(*args):
            return True
        replacement = (primary, primary.__code__, secondary, secondary.__code__)
        with patch.object(self.runner, "_LEAF_VERIFIER_BASELINE", replacement):
            with patch.object(self.runner, "verify_leaf_global_bindings", primary):
                with patch.object(self.runner, "independently_verify_leaf_evidence", secondary):
                    self.assertFalse(self.runner.verify_leaf_evidence_gateway(
                        self.fn, self.proof))


class LeafAnchorContinuityV210Tests(unittest.TestCase):
    def setUp(self):
        import pp_recovery_strict_ci_runner as runner
        self.runner = runner
        self.fn = LeafListContinuityV198Tests.make_leaf([None])
        self.proof = runner.snapshot_leaf_global_bindings(self.fn)

    def test_original_anchor_accepted(self):
        self.assertIs(self.runner.verify_leaf_evidence_gateway(self.fn, self.proof), True)

    def test_anchor_replacement_rejected_without_call(self):
        with patch.object(self.runner, "_leaf_baseline_intact", return_value=True) as substitute:
            self.assertFalse(self.runner.verify_leaf_evidence_gateway(self.fn, self.proof))
            substitute.assert_not_called()

    def test_anchor_code_copy_rejected(self):
        anchor = self.runner._leaf_baseline_intact
        original = anchor.__code__
        try:
            anchor.__code__ = original.replace()
            self.assertFalse(self.runner.verify_leaf_evidence_gateway(self.fn, self.proof))
        finally:
            anchor.__code__ = original

    def test_closure_content_replacement_rejected(self):
        anchor = self.runner._leaf_baseline_intact
        cell = anchor.__closure__[anchor.__code__.co_freevars.index("baseline")]
        original = cell.cell_contents
        try:
            cell.cell_contents = tuple(list(original))
            self.assertFalse(self.runner.verify_leaf_evidence_gateway(self.fn, self.proof))
        finally:
            cell.cell_contents = original

    def test_coordinated_baseline_and_cell_replacement_rejected(self):
        anchor = self.runner._leaf_baseline_intact
        cell = anchor.__closure__[anchor.__code__.co_freevars.index("baseline")]
        original = cell.cell_contents
        replacement = tuple(list(original))
        try:
            cell.cell_contents = replacement
            with patch.object(self.runner, "_LEAF_VERIFIER_BASELINE", replacement):
                self.assertIs(anchor(), True)
                self.assertFalse(self.runner.verify_leaf_evidence_gateway(self.fn, self.proof))
        finally:
            cell.cell_contents = original

    def test_empty_closure_cell_fails_closed(self):
        anchor = self.runner._leaf_baseline_intact
        cell = anchor.__closure__[0]
        original = cell.cell_contents
        try:
            del cell.cell_contents
            self.assertFalse(self.runner.verify_leaf_evidence_gateway(self.fn, self.proof))
        finally:
            cell.cell_contents = original


class ExternalIntegrityEvidenceV211Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import pp_recovery_strict_ci_runner as runner
        self.runner = runner
        self.verify = runner.verify_external_integrity_evidence
        self.artifact = b"synthetic external evidence"
        self.digest = hashlib.sha256(self.artifact).digest()

    def test_exact_bytes_match(self):
        self.assertIs(self.verify(self.artifact, self.digest), True)

    def test_changed_artifact_rejected(self):
        self.assertIs(self.verify(self.artifact + b"!", self.digest), False)

    def test_wrong_digest_rejected(self):
        self.assertFalse(self.verify(self.artifact, bytes(32)))

    def test_invalid_digest_length_rejected(self):
        for value in (b"", self.digest[:-1], self.digest + b"x"):
            self.assertFalse(self.verify(self.artifact, value))

    def test_mutable_input_rejected(self):
        self.assertFalse(self.verify(bytearray(self.artifact), self.digest))
        self.assertFalse(self.verify(self.artifact, bytearray(self.digest)))

    def test_bytes_subclass_rejected(self):
        class Derived(bytes):
            pass
        self.assertFalse(self.verify(Derived(self.artifact), self.digest))
        self.assertFalse(self.verify(self.artifact, Derived(self.digest)))

    def test_size_bound(self):
        self.assertTrue(self.verify(self.artifact, self.digest, max_bytes=len(self.artifact)))
        self.assertFalse(self.verify(self.artifact, self.digest, max_bytes=len(self.artifact)-1))

    def test_invalid_limit_rejected(self):
        for value in (True, 0, -1, 16 * 1024 * 1024 + 1, None):
            self.assertFalse(self.verify(self.artifact, self.digest, max_bytes=value))

    def test_empty_artifact_rejected(self):
        import hashlib
        self.assertFalse(self.verify(b"", hashlib.sha256(b"").digest()))

    def test_digest_failure_denied(self):
        with patch.object(self.runner.hashlib, "sha256", side_effect=RuntimeError):
            self.assertFalse(self.verify(self.artifact, self.digest))


class ExternalEvidenceManifestV212Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import json
        import pp_recovery_strict_ci_runner as runner
        self.hashlib = hashlib
        self.json = json
        self.verify = runner.verify_external_evidence_manifest
        self.artifact = b"synthetic revision evidence"
        self.record = {
            "schema": "palaco-pp-evidence-v1", "revision": "a" * 40,
            "purpose": "recovery-ci", "artifact_id": "receipt-python311",
            "size": len(self.artifact),
            "sha256": hashlib.sha256(self.artifact).hexdigest(),
        }
        self.context = dict(expected_revision="a" * 40,
                            expected_purpose="recovery-ci",
                            expected_artifact_id="receipt-python311")

    def encode(self, record):
        return self.json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")

    def check(self, manifest=None, artifact=None, digest=None, **context):
        if manifest is None:
            manifest = self.encode(self.record)
        if artifact is None:
            artifact = self.artifact
        if digest is None:
            digest = self.hashlib.sha256(manifest).digest()
        return self.verify(artifact, manifest, digest, **dict(self.context, **context))

    def test_exact_manifest_accepted(self):
        self.assertIs(self.check(), True)

    def test_wrong_revision_rejected(self):
        self.assertFalse(self.check(expected_revision="b" * 40))

    def test_wrong_purpose_rejected(self):
        self.assertFalse(self.check(expected_purpose="other"))

    def test_wrong_artifact_identity_rejected(self):
        self.assertFalse(self.check(expected_artifact_id="receipt-python312"))

    def test_changed_artifact_rejected(self):
        self.assertFalse(self.check(artifact=b"x" * len(self.artifact)))

    def test_wrong_manifest_digest_rejected(self):
        self.assertFalse(self.check(digest=bytes(32)))

    def test_noncanonical_manifest_rejected(self):
        self.assertFalse(self.check(manifest=self.json.dumps(self.record).encode("ascii")))

    def test_duplicate_key_rejected(self):
        raw = self.encode(self.record)
        self.assertFalse(self.check(manifest=b'{"schema":"palaco-pp-evidence-v1",' + raw[1:]))

    def test_missing_and_unknown_fields_rejected(self):
        for record in (dict(self.record, extra=1),
                       {k: v for k, v in self.record.items() if k != "size"}):
            self.assertFalse(self.check(manifest=self.encode(record)))

    def test_schema_size_and_hash_constraints(self):
        for change in ({"schema": "v2"}, {"size": True},
                       {"size": len(self.artifact) + 1},
                       {"sha256": self.record["sha256"].upper()},
                       {"sha256": "z" * 64}):
            self.assertFalse(self.check(manifest=self.encode(dict(self.record, **change))))

    def test_malformed_and_oversized_manifest_rejected(self):
        for raw in (b"[]", b"{", b"\\xff", b" " * 4097):
            self.assertFalse(self.check(manifest=raw))

    def test_invalid_expected_context_rejected(self):
        for context in ({"expected_revision": "A" * 40},
                        {"expected_purpose": "../escape"},
                        {"expected_artifact_id": ""},
                        {"expected_artifact_id": "x" * 129}):
            self.assertFalse(self.check(**context))


class SignedExternalEvidenceV213Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import json
        import pp_recovery_strict_ci_runner as runner
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        self.runner = runner
        self.hashlib = hashlib
        self.key = Ed25519PrivateKey.generate()
        self.other = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.other_public = self.other.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.artifact = b"synthetic signed evidence"
        self.manifest = json.dumps({
            "schema": "palaco-pp-evidence-v1", "revision": "a" * 40,
            "purpose": "recovery-ci", "artifact_id": "receipt-python311",
            "size": len(self.artifact), "sha256": hashlib.sha256(self.artifact).hexdigest(),
        }, sort_keys=True, separators=(",", ":")).encode("ascii")
        self.domain = b"PALACO-PP:EXTERNAL-EVIDENCE-MANIFEST:v1\x00"
        self.signature = self.key.sign(self.domain + self.manifest)
        self.args = dict(artifact=self.artifact, manifest=self.manifest,
                         expected_manifest_digest=hashlib.sha256(self.manifest).digest(),
                         signature=self.signature, public_key=self.public,
                         expected_signer_digest=hashlib.sha256(self.public).digest(),
                         expected_revision="a" * 40, expected_purpose="recovery-ci",
                         expected_artifact_id="receipt-python311")

    def check(self, **changes):
        return self.runner.verify_signed_external_evidence_manifest(**dict(self.args, **changes))

    def test_valid_signed_manifest(self):
        self.assertIs(self.check(), True)

    def test_wrong_signature(self):
        self.assertFalse(self.check(signature=bytes(64)))

    def test_wrong_signer(self):
        self.assertFalse(self.check(public_key=self.other_public,
                                    signature=self.other.sign(self.domain + self.manifest)))

    def test_wrong_signer_pin(self):
        self.assertFalse(self.check(expected_signer_digest=bytes(32)))

    def test_cross_domain_signature(self):
        self.assertFalse(self.check(signature=self.key.sign(b"OTHER\x00" + self.manifest)))

    def test_unsigned_domain_signature(self):
        self.assertFalse(self.check(signature=self.key.sign(self.manifest)))

    def test_wrong_context(self):
        self.assertFalse(self.check(expected_revision="b" * 40))
        self.assertFalse(self.check(expected_purpose="other"))
        self.assertFalse(self.check(expected_artifact_id="receipt-python312"))

    def test_artifact_tampering(self):
        self.assertFalse(self.check(artifact=b"x" * len(self.artifact)))

    def test_manifest_tampering_even_with_updated_digest(self):
        changed = self.manifest.replace(b"recovery-ci", b"recovery-cj")
        self.assertFalse(self.check(manifest=changed,
                                    expected_manifest_digest=self.hashlib.sha256(changed).digest(),
                                    expected_purpose="recovery-cj"))

    def test_invalid_key_signature_and_pin_types_or_lengths(self):
        for change in (dict(signature=b""), dict(signature=bytearray(self.signature)),
                       dict(public_key=b""), dict(public_key=bytearray(self.public)),
                       dict(expected_signer_digest=b""),
                       dict(expected_signer_digest=bytearray(self.args["expected_signer_digest"]))):
            self.assertFalse(self.check(**change))

    def test_backend_failure_denied(self):
        with patch("cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PublicKey.from_public_bytes",
                   side_effect=RuntimeError):
            self.assertFalse(self.check())


class RegisteredExternalEvidenceV214Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import json
        import pp_recovery_strict_ci_runner as runner
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        self.hashlib = hashlib
        self.json = json
        self.verify = runner.verify_registered_external_evidence
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        artifact = b"synthetic registry evidence"
        manifest = self.encode({
            "schema": "palaco-pp-evidence-v1", "revision": "a" * 40,
            "purpose": "recovery-ci", "artifact_id": "receipt-python311",
            "size": len(artifact), "sha256": hashlib.sha256(artifact).hexdigest(),
        })
        self.entry = {"sha256": hashlib.sha256(public).hexdigest(),
                      "status": "active", "purposes": ["recovery-ci"]}
        self.record = {"schema": "palaco-pp-signer-registry-v1",
                       "generation": 2, "signers": [self.entry]}
        self.args = dict(artifact=artifact, manifest=manifest,
                         expected_manifest_digest=hashlib.sha256(manifest).digest(),
                         signature=key.sign(b"PALACO-PP:EXTERNAL-EVIDENCE-MANIFEST:v1\x00" + manifest),
                         public_key=public, expected_generation=2,
                         expected_revision="a" * 40, expected_purpose="recovery-ci",
                         expected_artifact_id="receipt-python311")

    def encode(self, value):
        return self.json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")

    def check(self, record=None, raw=None, **changes):
        if raw is None:
            raw = self.encode(self.record if record is None else record)
        args = dict(self.args, registry=raw,
                    expected_registry_digest=self.hashlib.sha256(raw).digest())
        return self.verify(**dict(args, **changes))

    def test_registered_active_signer(self):
        self.assertIs(self.check(), True)

    def test_revoked_signer(self):
        self.entry["status"] = "revoked"
        self.assertFalse(self.check())

    def test_unregistered_signer(self):
        self.entry["sha256"] = "0" * 64
        self.assertFalse(self.check())

    def test_wrong_purpose(self):
        self.entry["purposes"] = ["other"]
        self.assertFalse(self.check())

    def test_stale_and_future_generation(self):
        for generation in (1, 3, True, 0):
            self.assertFalse(self.check(expected_generation=generation))

    def test_wrong_registry_digest(self):
        self.assertFalse(self.check(expected_registry_digest=bytes(32)))

    def test_duplicate_signer_even_if_revoked(self):
        self.record["signers"].append(dict(self.entry, status="revoked"))
        self.assertFalse(self.check())

    def test_duplicate_purposes(self):
        self.entry["purposes"].append("recovery-ci")
        self.assertFalse(self.check())

    def test_malformed_unrelated_entry_rejects_entire_registry(self):
        self.record["signers"].append({"sha256": "0" * 64, "status": "unknown",
                                       "purposes": ["other"]})
        self.assertFalse(self.check())

    def test_noncanonical_and_duplicate_json_keys(self):
        self.assertFalse(self.check(raw=self.json.dumps(self.record).encode("ascii")))
        self.assertFalse(self.check(raw=b'{"generation":2,' + self.encode(self.record)[1:]))

    def test_registry_bounds_and_schema(self):
        for record in (dict(self.record, schema="other"),
                       dict(self.record, generation=True),
                       dict(self.record, signers=[]),
                       dict(self.record, signers=[self.entry] * 257),
                       dict(self.record, extra=True)):
            self.assertFalse(self.check(record=record))
        self.assertFalse(self.check(raw=b" " * 65537))

    def test_signature_and_manifest_checks_remain_required(self):
        self.assertFalse(self.check(signature=bytes(64)))
        self.assertFalse(self.check(expected_revision="b" * 40))
        self.assertFalse(self.check(artifact=b"tampered"))


class SignerRegistryTransitionV215Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import json
        import copy
        import pp_recovery_strict_ci_runner as runner
        self.hashlib = hashlib
        self.json = json
        self.verify = runner.verify_signer_registry_transition
        self.old = {"schema": "palaco-pp-signer-registry-v1", "generation": 2,
                    "signers": [
                        {"sha256": "a" * 64, "status": "active", "purposes": ["ci", "audit"]},
                        {"sha256": "b" * 64, "status": "revoked", "purposes": ["ci"]},
                    ]}
        self.new = copy.deepcopy(self.old)
        self.new["generation"] = 3

    def encode(self, value):
        return self.json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")

    def check(self, **changes):
        old = self.encode(self.old)
        new = self.encode(self.new)
        args = dict(previous=old, successor=new,
                    previous_digest=self.hashlib.sha256(old).digest(),
                    successor_digest=self.hashlib.sha256(new).digest(),
                    previous_generation=2, successor_generation=3)
        return self.verify(**dict(args, **changes))

    def test_adjacent_unchanged_signers(self):
        self.assertIs(self.check(), True)

    def test_active_signer_revocation(self):
        self.new["signers"][0]["status"] = "revoked"
        self.assertTrue(self.check())

    def test_revoked_signer_cannot_reactivate(self):
        self.new["signers"][1]["status"] = "active"
        self.assertFalse(self.check())

    def test_revoked_signer_cannot_disappear(self):
        self.new["signers"].pop()
        self.assertFalse(self.check())

    def test_active_signer_cannot_disappear(self):
        self.new["signers"].pop(0)
        self.assertFalse(self.check())

    def test_revoked_purpose_history_immutable(self):
        self.new["signers"][1]["purposes"] = ["audit"]
        self.assertFalse(self.check())

    def test_active_purpose_narrowing_allowed(self):
        self.new["signers"][0]["purposes"] = ["ci"]
        self.assertTrue(self.check())

    def test_active_purpose_expansion_denied(self):
        self.new["signers"][0]["purposes"].append("other")
        self.assertFalse(self.check())

    def test_new_signer_allowed(self):
        self.new["signers"].append({"sha256": "c" * 64, "status": "active",
                                    "purposes": ["ci"]})
        self.assertTrue(self.check())

    def test_generation_skip_rollback_and_repeat_denied(self):
        for generation in (1, 2, 4):
            self.new["generation"] = generation
            self.assertFalse(self.check(successor_generation=generation))

    def test_both_digest_anchors_required(self):
        self.assertFalse(self.check(previous_digest=bytes(32)))
        self.assertFalse(self.check(successor_digest=bytes(32)))

    def test_duplicate_signer_in_either_snapshot_denied(self):
        for snapshot in (self.old, self.new):
            snapshot["signers"].append(dict(snapshot["signers"][0]))
            self.assertFalse(self.check())
            snapshot["signers"].pop()

    def test_invalid_prior_snapshot_denied(self):
        self.old["signers"][0]["status"] = "unknown"
        self.assertFalse(self.check())

    def test_noncanonical_successor_denied_even_with_matching_digest(self):
        raw = self.json.dumps(self.new).encode("ascii")
        self.assertFalse(self.check(successor=raw,
                                    successor_digest=self.hashlib.sha256(raw).digest()))

    def test_invalid_generation_types_denied(self):
        self.assertFalse(self.check(previous_generation=True))
        self.assertFalse(self.check(successor_generation=3.0))


class SignedRegistryTransitionV216Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import json
        import copy
        import pp_recovery_strict_ci_runner as runner
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        self.hashlib = hashlib
        self.json = json
        self.verify = runner.verify_signed_signer_registry_transition
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.pin = hashlib.sha256(self.public).digest()
        self.old = {"schema": "palaco-pp-signer-registry-v1", "generation": 2,
                    "signers": [{"sha256": "a" * 64, "status": "revoked",
                                 "purposes": ["ci"]}]}
        self.new = copy.deepcopy(self.old)
        self.new["generation"] = 3
        self.domain = b"PALACO-PP:SIGNER-REGISTRY-TRANSITION:v1\x00"

    def encode(self, value):
        return self.json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")

    def arguments(self):
        old, new = self.encode(self.old), self.encode(self.new)
        od, nd = self.hashlib.sha256(old).digest(), self.hashlib.sha256(new).digest()
        message = self.encode({
            "schema": "palaco-pp-registry-transition-v1", "registry_id": "recovery",
            "governance_sha256": self.pin.hex(), "previous_generation": 2,
            "successor_generation": 3, "previous_sha256": od.hex(),
            "successor_sha256": nd.hex(),
        })
        return dict(previous=old, successor=new, previous_digest=od, successor_digest=nd,
                    signature=self.key.sign(self.domain + message),
                    governance_key=self.public, expected_governance_digest=self.pin,
                    previous_generation=2, successor_generation=3,
                    expected_registry_id="recovery"), message

    def check(self, **changes):
        args, _ = self.arguments()
        return self.verify(**dict(args, **changes))

    def test_valid_transition(self):
        self.assertIs(self.check(), True)

    def test_bad_signature(self):
        self.assertFalse(self.check(signature=bytes(64)))

    def test_bad_governance_pin(self):
        self.assertFalse(self.check(expected_governance_digest=bytes(32)))

    def test_cross_registry_replay(self):
        self.assertFalse(self.check(expected_registry_id="other"))

    def test_cross_domain_signature(self):
        _, message = self.arguments()
        self.assertFalse(self.check(signature=self.key.sign(b"OTHER\x00" + message)))

    def test_unsigned_domain(self):
        _, message = self.arguments()
        self.assertFalse(self.check(signature=self.key.sign(message)))

    def test_changed_successor_even_with_new_digest(self):
        args, _ = self.arguments()
        self.new["signers"].append({"sha256": "b" * 64, "status": "active",
                                    "purposes": ["ci"]})
        raw = self.encode(self.new)
        args.update(successor=raw, successor_digest=self.hashlib.sha256(raw).digest())
        self.assertFalse(self.verify(**args))

    def test_signed_revocation_reactivation_rejected(self):
        self.new["signers"][0]["status"] = "active"
        self.assertFalse(self.check())

    def test_governance_key_cannot_be_evidence_signer(self):
        self.new["signers"].append({"sha256": self.pin.hex(), "status": "active",
                                    "purposes": ["ci"]})
        self.assertFalse(self.check())

    def test_governance_key_cannot_be_historical_tombstone(self):
        for record in (self.old, self.new):
            record["signers"][0]["sha256"] = self.pin.hex()
        self.assertFalse(self.check())

    def test_wrong_generation_or_previous_anchor(self):
        self.assertFalse(self.check(previous_generation=1))
        self.assertFalse(self.check(previous_digest=bytes(32)))

    def test_invalid_key_signature_and_registry_id(self):
        for changes in (dict(governance_key=b""), dict(signature=b""),
                        dict(governance_key=bytearray(self.public)),
                        dict(expected_registry_id="../invalid")):
            self.assertFalse(self.check(**changes))

    def test_backend_failure_denied(self):
        with patch("cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PublicKey.from_public_bytes",
                   side_effect=RuntimeError):
            self.assertFalse(self.check())


class DualGovernanceRegistryTransitionV217Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import json
        import copy
        import pp_recovery_strict_ci_runner as runner
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        self.hashlib = hashlib
        self.json = json
        self.verify = runner.verify_dual_governance_registry_transition
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.public = tuple(k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
                            for k in self.keys)
        self.pins = tuple(hashlib.sha256(k).digest() for k in self.public)
        self.old = {"schema": "palaco-pp-signer-registry-v1", "generation": 2,
                    "signers": [{"sha256": "a" * 64, "status": "revoked",
                                 "purposes": ["ci"]}]}
        self.new = copy.deepcopy(self.old)
        self.new["generation"] = 3
        self.domain = b"PALACO-PP:SIGNER-REGISTRY-QUORUM:v1\x00"

    def encode(self, value):
        return self.json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")

    def arguments(self):
        old, new = self.encode(self.old), self.encode(self.new)
        od, nd = self.hashlib.sha256(old).digest(), self.hashlib.sha256(new).digest()
        message = self.domain + self.encode({
            "schema": "palaco-pp-registry-quorum-v1", "registry_id": "recovery",
            "governance_sha256": sorted(p.hex() for p in self.pins), "threshold": 2,
            "previous_generation": 2, "successor_generation": 3,
            "previous_sha256": od.hex(), "successor_sha256": nd.hex(),
        })
        return dict(previous=old, successor=new, previous_digest=od, successor_digest=nd,
                    signatures=tuple(k.sign(message) for k in self.keys),
                    governance_keys=self.public, expected_governance_digests=self.pins,
                    previous_generation=2, successor_generation=3,
                    expected_registry_id="recovery"), message

    def check(self, **changes):
        args, _ = self.arguments()
        return self.verify(**dict(args, **changes))

    def test_valid_dual_quorum(self):
        self.assertIs(self.check(), True)

    def test_one_signature_rejected(self):
        args, _ = self.arguments()
        self.assertFalse(self.check(signatures=args["signatures"][:1]))

    def test_either_invalid_signature_rejected(self):
        args, _ = self.arguments()
        for index in range(2):
            signatures = list(args["signatures"])
            signatures[index] = bytes(64)
            self.assertFalse(self.check(signatures=tuple(signatures)))

    def test_duplicate_key_cannot_supply_quorum(self):
        args, _ = self.arguments()
        self.assertFalse(self.check(governance_keys=(self.public[0],) * 2,
                                    expected_governance_digests=(self.pins[0],) * 2,
                                    signatures=(args["signatures"][0],) * 2))

    def test_duplicate_pin_denied(self):
        self.assertFalse(self.check(expected_governance_digests=(self.pins[0],) * 2))

    def test_wrong_pin_denied(self):
        self.assertFalse(self.check(expected_governance_digests=(self.pins[0], bytes(32))))

    def test_swapped_signatures_denied(self):
        args, _ = self.arguments()
        self.assertFalse(self.check(signatures=args["signatures"][::-1]))

    def test_complete_tuple_reordering_allowed(self):
        args, _ = self.arguments()
        self.assertTrue(self.check(signatures=args["signatures"][::-1],
                                   governance_keys=self.public[::-1],
                                   expected_governance_digests=self.pins[::-1]))

    def test_cross_registry_replay_denied(self):
        self.assertFalse(self.check(expected_registry_id="other"))

    def test_cross_domain_denied(self):
        _, message = self.arguments()
        wrong = b"OTHER\x00" + message[len(self.domain):]
        self.assertFalse(self.check(signatures=tuple(k.sign(wrong) for k in self.keys)))

    def test_successor_substitution_denied(self):
        args, _ = self.arguments()
        self.new["signers"].append({"sha256": "b" * 64, "status": "active",
                                    "purposes": ["ci"]})
        raw = self.encode(self.new)
        args.update(successor=raw, successor_digest=self.hashlib.sha256(raw).digest())
        self.assertFalse(self.verify(**args))

    def test_revocation_reactivation_denied_even_with_quorum(self):
        self.new["signers"][0]["status"] = "active"
        self.assertFalse(self.check())

    def test_either_governance_key_conflicts_with_evidence_role(self):
        for pin in self.pins:
            self.new["signers"].append({"sha256": pin.hex(), "status": "active",
                                        "purposes": ["ci"]})
            self.assertFalse(self.check())
            self.new["signers"].pop()

    def test_mutable_collection_denied(self):
        args, _ = self.arguments()
        self.assertFalse(self.check(signatures=list(args["signatures"])))

    def test_invalid_prior_anchor_denied(self):
        self.assertFalse(self.check(previous_digest=bytes(32)))

    def test_backend_failure_denied(self):
        with patch("cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PublicKey.from_public_bytes",
                   side_effect=RuntimeError):
            self.assertFalse(self.check())


class DurableGovernanceCheckpointV218Tests(unittest.TestCase):
    def setUp(self):
        import tempfile
        import pathlib
        import pp_recovery_strict_ci_runner as runner
        self.runner = runner
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = str(pathlib.Path(self.temp.name) / "checkpoint.sqlite")
        self.fixture = DualGovernanceRegistryTransitionV217Tests()
        self.fixture.setUp()
        self.args, _ = self.fixture.arguments()

    def initialize(self, **changes):
        args = dict(database=self.database, registry_id="recovery",
                    registry=self.args["previous"], digest=self.args["previous_digest"],
                    generation=2, governance_pins=self.fixture.pins)
        return self.runner.initialize_governance_checkpoint(**dict(args, **changes))

    def advance(self, **changes):
        args = dict(self.args, database=self.database)
        return self.runner.advance_governance_checkpoint(**dict(args, **changes))

    def head(self):
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.database)) as db:
            return db.execute(
                "SELECT generation, digest, registry FROM pp_governance_checkpoint_v218 "
                "WHERE registry_id='recovery'").fetchone()

    def test_bootstrap_and_durable_advance(self):
        self.assertTrue(self.initialize())
        self.assertTrue(self.advance())
        self.assertEqual(self.head(), (3, self.args["successor_digest"], self.args["successor"]))

    def test_bootstrap_cannot_overwrite(self):
        self.assertTrue(self.initialize())
        self.assertTrue(self.advance())
        self.assertFalse(self.initialize())
        self.assertEqual(self.head()[0], 3)

    def test_replay_rejected(self):
        self.assertTrue(self.initialize())
        self.assertTrue(self.advance())
        self.assertFalse(self.advance())
        self.assertEqual(self.head()[0], 3)

    def test_invalid_quorum_leaves_head_unchanged(self):
        self.assertTrue(self.initialize())
        before = self.head()
        self.assertFalse(self.advance(signatures=(bytes(64), bytes(64))))
        self.assertEqual(self.head(), before)

    def test_uninitialized_store_not_created_on_advance(self):
        import pathlib
        self.assertFalse(self.advance())
        self.assertFalse(pathlib.Path(self.database).exists())

    def test_wrong_registry_id_denied(self):
        self.assertTrue(self.initialize())
        self.assertFalse(self.advance(expected_registry_id="other"))
        self.assertEqual(self.head()[0], 2)

    def test_mismatched_bootstrap_anchor_denied(self):
        self.assertFalse(self.initialize(digest=bytes(32)))

    def test_duplicate_bootstrap_pins_denied(self):
        self.assertFalse(self.initialize(governance_pins=(self.fixture.pins[0],) * 2))

    def test_different_stored_pins_denied(self):
        self.assertTrue(self.initialize(governance_pins=(bytes(32), self.fixture.pins[1])))
        self.assertFalse(self.advance())
        self.assertEqual(self.head()[0], 2)

    def test_memory_database_denied(self):
        self.assertFalse(self.initialize(database=":memory:"))
        self.assertFalse(self.advance(database=":memory:"))

    def test_concurrent_replay_only_one_writer_succeeds(self):
        from concurrent.futures import ThreadPoolExecutor
        self.assertTrue(self.initialize())
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.advance(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        self.assertEqual(self.head()[0], 3)

    def test_conflicting_successor_cannot_replace_accepted_head(self):
        self.assertTrue(self.initialize())
        self.assertTrue(self.advance())
        before = self.head()
        self.fixture.new["signers"].append(
            {"sha256": "b" * 64, "status": "active", "purposes": ["ci"]})
        alternate, _ = self.fixture.arguments()
        self.assertFalse(self.advance(**alternate))
        self.assertEqual(self.head(), before)


class GovernanceJournalV219Tests(unittest.TestCase):
    def setUp(self):
        import tempfile
        import pathlib
        import pp_recovery_strict_ci_runner as runner
        self.runner = runner
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = str(pathlib.Path(self.temp.name) / "journal.sqlite")
        self.fixture = DualGovernanceRegistryTransitionV217Tests()
        self.fixture.setUp()
        self.args, _ = self.fixture.arguments()
        self.assertTrue(runner.initialize_governance_checkpoint(
            self.database, "recovery", self.args["previous"],
            self.args["previous_digest"], generation=2,
            governance_pins=self.fixture.pins))

    def advance(self, **changes):
        return self.runner.advance_governance_checkpoint(
            **dict(self.args, database=self.database, **changes))

    def reconcile(self, **changes):
        return self.runner.reconcile_governance_transition(
            **dict(self.args, database=self.database, **changes))

    def sql(self, statement, params=()):
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.database)) as db:
            result = db.execute(statement, params).fetchall()
            db.commit()
            return result

    def test_before_commit(self):
        self.assertEqual(self.reconcile(), "NOT_COMMITTED")

    def test_after_commit(self):
        self.assertTrue(self.advance())
        self.assertEqual(self.reconcile(), "COMMITTED")

    def test_replay_does_not_duplicate_journal(self):
        self.assertTrue(self.advance())
        self.assertFalse(self.advance())
        self.assertEqual(self.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(1,)])
        self.assertEqual(self.reconcile(), "COMMITTED")

    def test_missing_proof_is_unknown(self):
        self.assertTrue(self.advance())
        self.sql("DELETE FROM pp_governance_journal_v219")
        self.assertEqual(self.reconcile(), "UNKNOWN")

    def test_tampered_signature_is_unknown(self):
        self.assertTrue(self.advance())
        self.sql("UPDATE pp_governance_journal_v219 SET signature_a=?", (bytes(64),))
        self.assertEqual(self.reconcile(), "UNKNOWN")

    def test_missing_journal_table_is_unknown(self):
        self.sql("DROP TABLE pp_governance_journal_v219")
        self.assertEqual(self.reconcile(), "UNKNOWN")

    def test_invalid_quorum_is_unknown(self):
        self.assertEqual(self.reconcile(signatures=(bytes(64), bytes(64))), "UNKNOWN")

    def test_insert_failure_rolls_back_head(self):
        self.sql("CREATE TRIGGER reject_journal BEFORE INSERT ON pp_governance_journal_v219 "
                 "BEGIN SELECT RAISE(ABORT, 'synthetic journal failure'); END")
        self.assertFalse(self.advance())
        self.assertEqual(self.sql("SELECT generation FROM pp_governance_checkpoint_v218"), [(2,)])
        self.assertEqual(self.reconcile(), "NOT_COMMITTED")

    def test_competing_writers_leave_one_proof(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.advance(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        self.assertEqual(self.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(1,)])
        self.assertEqual(self.reconcile(), "COMMITTED")

    def test_conflicting_head_is_unknown(self):
        self.assertTrue(self.advance())
        self.fixture.new["signers"].append(
            {"sha256": "b" * 64, "status": "active", "purposes": ["ci"]})
        alternate, _ = self.fixture.arguments()
        self.assertEqual(self.reconcile(**alternate), "UNKNOWN")

    def test_reordered_complete_quorum_reconciles(self):
        self.assertTrue(self.advance())
        self.assertEqual(self.reconcile(
            signatures=self.args["signatures"][::-1],
            governance_keys=self.args["governance_keys"][::-1],
            expected_governance_digests=self.args["expected_governance_digests"][::-1]),
            "COMMITTED")

    def test_head_tampering_is_unknown(self):
        self.assertTrue(self.advance())
        self.sql("UPDATE pp_governance_checkpoint_v218 SET digest=?", (bytes(32),))
        self.assertEqual(self.reconcile(), "UNKNOWN")


class HistoricalGovernanceJournalV220Tests(unittest.TestCase):
    def setUp(self):
        import tempfile
        import pathlib
        import pp_recovery_strict_ci_runner as runner
        self.runner = runner
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = str(pathlib.Path(self.temp.name) / "audit.sqlite")
        self.fixture = DualGovernanceRegistryTransitionV217Tests()
        self.fixture.setUp()
        self.args, _ = self.fixture.arguments()
        self.assertTrue(runner.initialize_governance_checkpoint(
            self.database, "recovery", self.args["previous"],
            self.args["previous_digest"], generation=2,
            governance_pins=self.fixture.pins))

    def advance(self):
        self.assertTrue(self.runner.advance_governance_checkpoint(
            **dict(self.args, database=self.database)))

    def audit(self, **changes):
        args = dict(database=self.database, initial_registry=self.args["previous"],
                    initial_digest=self.args["previous_digest"], initial_generation=2,
                    expected_final_generation=3,
                    expected_final_digest=self.args["successor_digest"],
                    expected_registry_id="recovery", governance_pins=self.fixture.pins)
        return self.runner.audit_governance_journal(**dict(args, **changes))

    def sql(self, statement, params=()):
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.database)) as db:
            db.execute(statement, params)
            db.commit()

    def test_valid_journal(self):
        self.advance()
        self.assertIs(self.audit(), True)

    def test_empty_bootstrap_chain(self):
        self.assertTrue(self.audit(expected_final_generation=2,
                                   expected_final_digest=self.args["previous_digest"]))

    def test_missing_transition(self):
        self.advance()
        self.sql("DELETE FROM pp_governance_journal_v219")
        self.assertFalse(self.audit())

    def test_signature_tampering(self):
        self.advance()
        self.sql("UPDATE pp_governance_journal_v219 SET signature_b=?", (bytes(64),))
        self.assertFalse(self.audit())

    def test_generation_gap(self):
        self.advance()
        self.sql("UPDATE pp_governance_journal_v219 SET generation=4")
        self.assertFalse(self.audit())

    def test_prior_snapshot_tampering(self):
        self.advance()
        self.sql("UPDATE pp_governance_journal_v219 SET previous_registry=?", (b"{}",))
        self.assertFalse(self.audit())

    def test_head_snapshot_tampering(self):
        self.advance()
        self.sql("UPDATE pp_governance_checkpoint_v218 SET registry=?", (b"{}",))
        self.assertFalse(self.audit())

    def test_external_final_anchor_required(self):
        self.advance()
        self.assertFalse(self.audit(expected_final_digest=bytes(32)))

    def test_external_initial_anchor_required(self):
        self.advance()
        self.assertFalse(self.audit(initial_digest=bytes(32)))

    def test_external_pin_mismatch(self):
        self.advance()
        self.assertFalse(self.audit(governance_pins=(bytes(32), self.fixture.pins[1])))

    def test_unexpected_extra_transition(self):
        self.advance()
        self.sql("INSERT INTO pp_governance_journal_v219 SELECT registry_id, 4, "
                 "previous_digest, successor_digest, previous_registry, successor_registry, "
                 "key_a, key_b, signature_a, signature_b FROM pp_governance_journal_v219")
        self.assertFalse(self.audit())

    def test_wrong_registry_identity(self):
        self.advance()
        self.assertFalse(self.audit(expected_registry_id="other"))

    def test_invalid_bounds(self):
        self.assertFalse(self.audit(expected_final_generation=4099))
        self.assertFalse(self.audit(initial_generation=True))
        self.assertFalse(self.audit(expected_final_generation=1))

    def test_two_consecutive_transitions(self):
        self.advance()
        import copy
        old = copy.deepcopy(self.fixture.new)
        new = copy.deepcopy(old)
        new["generation"] = 4
        old_raw, new_raw = self.fixture.encode(old), self.fixture.encode(new)
        od = self.fixture.hashlib.sha256(old_raw).digest()
        nd = self.fixture.hashlib.sha256(new_raw).digest()
        msg = self.fixture.domain + self.fixture.encode({
            "schema": "palaco-pp-registry-quorum-v1", "registry_id": "recovery",
            "governance_sha256": sorted(p.hex() for p in self.fixture.pins),
            "threshold": 2, "previous_generation": 3, "successor_generation": 4,
            "previous_sha256": od.hex(), "successor_sha256": nd.hex(),
        })
        self.assertTrue(self.runner.advance_governance_checkpoint(
            self.database, old_raw, new_raw, od, nd,
            tuple(k.sign(msg) for k in self.fixture.keys),
            self.fixture.public, self.fixture.pins, previous_generation=3,
            successor_generation=4, expected_registry_id="recovery"))
        self.assertTrue(self.audit(expected_final_generation=4, expected_final_digest=nd))
        self.sql("DELETE FROM pp_governance_journal_v219 WHERE generation=3")
        self.assertFalse(self.audit(expected_final_generation=4, expected_final_digest=nd))


class MandatoryHistoricalAuditV221Tests(unittest.TestCase):
    def setUp(self):
        import tempfile
        import pathlib
        import pp_recovery_strict_ci_runner as runner
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        self.runner = runner
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = str(pathlib.Path(self.temp.name) / "gate.sqlite")
        self.fixture = DualGovernanceRegistryTransitionV217Tests()
        self.fixture.setUp()
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        sha = self.fixture.hashlib.sha256
        self.fixture.new["signers"].append(
            {"sha256": sha(public).hexdigest(), "status": "active",
             "purposes": ["recovery-ci"]})
        transition, _ = self.fixture.arguments()
        self.assertTrue(runner.initialize_governance_checkpoint(
            self.database, "recovery", transition["previous"],
            transition["previous_digest"], generation=2,
            governance_pins=self.fixture.pins))
        self.assertTrue(runner.advance_governance_checkpoint(
            **dict(transition, database=self.database)))
        artifact = b"synthetic audited evidence"
        manifest = self.fixture.encode({
            "schema": "palaco-pp-evidence-v1", "revision": "a" * 40,
            "purpose": "recovery-ci", "artifact_id": "receipt-python311",
            "size": len(artifact), "sha256": sha(artifact).hexdigest(),
        })
        self.args = dict(database=self.database,
                         initial_registry=transition["previous"],
                         initial_digest=transition["previous_digest"],
                         registry=transition["successor"],
                         expected_registry_digest=transition["successor_digest"],
                         artifact=artifact, manifest=manifest,
                         expected_manifest_digest=sha(manifest).digest(),
                         signature=key.sign(b"PALACO-PP:EXTERNAL-EVIDENCE-MANIFEST:v1\x00" + manifest),
                         public_key=public, initial_generation=2, expected_generation=3,
                         expected_registry_id="recovery", governance_pins=self.fixture.pins,
                         expected_revision="a" * 40, expected_purpose="recovery-ci",
                         expected_artifact_id="receipt-python311")

    def check(self, **changes):
        return self.runner.verify_historically_audited_external_evidence(
            **dict(self.args, **changes))

    def sql(self, statement, params=()):
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.database)) as db:
            db.execute(statement, params)
            db.commit()

    def test_valid_history_and_signed_evidence(self):
        self.assertIs(self.check(), True)

    def test_missing_journal_denied_before_evidence_check(self):
        self.sql("DELETE FROM pp_governance_journal_v219")
        with patch.object(self.runner, "verify_registered_external_evidence",
                          wraps=self.runner.verify_registered_external_evidence) as verify:
            self.assertFalse(self.check())
            verify.assert_not_called()

    def test_tampered_history_denied(self):
        self.sql("UPDATE pp_governance_journal_v219 SET signature_a=?", (bytes(64),))
        self.assertFalse(self.check())

    def test_legacy_unjournaled_head_change_denied(self):
        self.sql("UPDATE pp_governance_checkpoint_v218 SET generation=4")
        self.assertFalse(self.check())

    def test_wrong_registry_bytes_denied(self):
        self.assertFalse(self.check(registry=b"{}"))

    def test_wrong_initial_anchor_denied(self):
        self.assertFalse(self.check(initial_digest=bytes(32)))

    def test_wrong_governance_pins_denied(self):
        self.assertFalse(self.check(governance_pins=(bytes(32), self.fixture.pins[1])))

    def test_bad_evidence_signature_denied(self):
        self.assertFalse(self.check(signature=bytes(64)))

    def test_bad_artifact_and_context_denied(self):
        self.assertFalse(self.check(artifact=b"tampered"))
        self.assertFalse(self.check(expected_revision="b" * 40))

    def test_audit_exception_denied(self):
        with patch.object(self.runner, "audit_governance_journal", side_effect=RuntimeError):
            self.assertFalse(self.check())

    def test_non_boolean_audit_verdict_denied(self):
        with patch.object(self.runner, "audit_governance_journal", return_value=1):
            self.assertFalse(self.check())

    def test_non_boolean_evidence_verdict_denied(self):
        with patch.object(self.runner, "verify_registered_external_evidence", return_value=1):
            self.assertFalse(self.check())


class StorageWriterFencingV222Tests(unittest.TestCase):
    def setUp(self):
        import tempfile
        import pathlib
        import pp_recovery_strict_ci_runner as runner
        self.runner = runner
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = str(pathlib.Path(self.temp.name) / "fenced.sqlite")
        self.fixture = DualGovernanceRegistryTransitionV217Tests()
        self.fixture.setUp()
        self.args, _ = self.fixture.arguments()
        self.assertTrue(runner.initialize_governance_checkpoint(
            self.database, "recovery", self.args["previous"],
            self.args["previous_digest"], generation=2,
            governance_pins=self.fixture.pins))

    def install(self, **changes):
        args = dict(database=self.database, initial_registry=self.args["previous"],
                    initial_digest=self.args["previous_digest"], initial_generation=2,
                    expected_final_generation=2, expected_final_digest=self.args["previous_digest"],
                    expected_registry_id="recovery", governance_pins=self.fixture.pins)
        return self.runner.install_governance_writer_fence(**dict(args, **changes))

    def advance(self, **changes):
        args = dict(self.args, database=self.database, initial_registry=self.args["previous"],
                    initial_digest=self.args["previous_digest"], initial_generation=2)
        return self.runner.advance_fenced_governance_checkpoint(**dict(args, **changes))

    def sql(self, statement, params=()):
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.database)) as db:
            result = db.execute(statement, params).fetchall()
            db.commit()
            return result

    def head(self):
        return self.sql("SELECT generation FROM pp_governance_checkpoint_v218")[0][0]

    def test_explicit_migration_and_valid_fenced_advance(self):
        self.assertTrue(self.install())
        self.assertTrue(self.advance())
        self.assertEqual(self.head(), 3)
        self.assertEqual(self.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(1,)])

    def test_unfenced_store_denies_new_writer(self):
        self.assertFalse(self.advance())
        self.assertEqual(self.head(), 2)

    def test_legacy_writer_denied_after_migration(self):
        self.assertTrue(self.install())
        self.assertFalse(self.runner.advance_governance_checkpoint(
            **dict(self.args, database=self.database)))
        self.assertEqual(self.head(), 2)

    def test_legacy_bootstrap_denied(self):
        self.assertTrue(self.install())
        self.assertFalse(self.runner.initialize_governance_checkpoint(
            self.database, "other", self.args["previous"], self.args["previous_digest"],
            generation=2, governance_pins=self.fixture.pins))

    def test_direct_head_update_and_delete_denied(self):
        import sqlite3
        self.assertTrue(self.install())
        for statement in ("UPDATE pp_governance_checkpoint_v218 SET generation=9",
                          "DELETE FROM pp_governance_checkpoint_v218"):
            with self.assertRaises(sqlite3.Error):
                self.sql(statement)
        self.assertEqual(self.head(), 2)

    def test_journal_insert_update_and_delete_denied(self):
        import sqlite3
        self.assertTrue(self.install())
        self.assertTrue(self.advance())
        for statement in (
                "INSERT INTO pp_governance_journal_v219 SELECT registry_id,4,"
                "previous_digest,successor_digest,previous_registry,successor_registry,"
                "key_a,key_b,signature_a,signature_b FROM pp_governance_journal_v219",
                "UPDATE pp_governance_journal_v219 SET signature_a=zeroblob(64)",
                "DELETE FROM pp_governance_journal_v219"):
            with self.assertRaises(sqlite3.Error):
                self.sql(statement)

    def test_wrong_migration_anchor_denied_without_triggers(self):
        self.assertFalse(self.install(expected_final_digest=bytes(32)))
        self.assertEqual(self.sql("SELECT count(*) FROM sqlite_master WHERE type='trigger'"), [(0,)])

    def test_missing_trigger_denies_fenced_writer(self):
        self.assertTrue(self.install())
        self.sql("DROP TRIGGER pp_v222_head_update")
        self.assertFalse(self.advance())
        self.assertEqual(self.head(), 2)

    def test_invalid_quorum_denied(self):
        self.assertTrue(self.install())
        self.assertFalse(self.advance(signatures=(bytes(64), bytes(64))))
        self.assertEqual(self.head(), 2)

    def test_post_write_audit_failure_rolls_back_both(self):
        self.assertTrue(self.install())
        with patch.object(self.runner, "_v222_audit_locked", side_effect=[True, False]):
            self.assertFalse(self.advance())
        self.assertEqual(self.head(), 2)
        self.assertEqual(self.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(0,)])

    def test_concurrent_fenced_writers_only_one_succeeds(self):
        from concurrent.futures import ThreadPoolExecutor
        self.assertTrue(self.install())
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.advance(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        self.assertEqual(self.head(), 3)

    def test_migration_rejects_multiple_registries(self):
        self.assertTrue(self.runner.initialize_governance_checkpoint(
            self.database, "other", self.args["previous"], self.args["previous_digest"],
            generation=2, governance_pins=self.fixture.pins))
        self.assertFalse(self.install())


class StorageSchemaAttestationV223Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = StorageWriterFencingV222Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.assertTrue(self.fixture.install())
        self.args = dict(
            database=self.fixture.database,
            initial_registry=self.fixture.args["previous"],
            initial_digest=self.fixture.args["previous_digest"],
            initial_generation=2, expected_final_generation=2,
            expected_final_digest=self.fixture.args["previous_digest"],
            expected_registry_id="recovery", governance_pins=self.fixture.fixture.pins)
        # Synthetic reference captured before tampering; no production trust claim.
        with closing(sqlite3.connect(self.fixture.database)) as db:
            manifest = self.runner._v223_storage_schema_manifest(db)
        self.args["expected_schema_digest"] = hashlib.sha256(manifest).digest()

    def check(self, **changes):
        return self.runner.attest_governance_storage_schema(**dict(self.args, **changes))

    def test_exact_schema_and_history(self):
        self.assertIs(self.check(), True)

    def test_wrong_schema_pin(self):
        self.assertFalse(self.check(expected_schema_digest=bytes(32)))

    def test_missing_trigger(self):
        self.fixture.sql("DROP TRIGGER pp_v222_head_update")
        self.assertFalse(self.check())

    def test_extra_table(self):
        self.fixture.sql("CREATE TABLE unexpected (x INTEGER)")
        self.assertFalse(self.check())

    def test_extra_index(self):
        self.fixture.sql("CREATE INDEX unexpected ON pp_governance_checkpoint_v218(generation)")
        self.assertFalse(self.check())

    def test_extra_trigger(self):
        self.fixture.sql("CREATE TRIGGER unexpected AFTER UPDATE ON pp_governance_checkpoint_v218 "
                         "BEGIN SELECT 1; END")
        self.assertFalse(self.check())

    def test_extra_view(self):
        self.fixture.sql("CREATE VIEW unexpected AS SELECT 1")
        self.assertFalse(self.check())

    def test_replaced_trigger(self):
        self.fixture.sql("DROP TRIGGER pp_v222_head_update")
        self.fixture.sql("CREATE TRIGGER pp_v222_head_update BEFORE UPDATE "
                         "ON pp_governance_checkpoint_v218 BEGIN SELECT 1; END")
        self.assertFalse(self.check())

    def test_wrong_history_anchor(self):
        self.assertFalse(self.check(expected_final_digest=bytes(32)))

    def test_valid_advance_preserves_schema(self):
        self.assertTrue(self.fixture.advance())
        self.assertTrue(self.check(expected_final_generation=3,
                                   expected_final_digest=self.fixture.args["successor_digest"]))

    def test_missing_fence_even_with_recomputed_pin(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture.sql("DROP TRIGGER pp_v222_head_update")
        with closing(sqlite3.connect(self.fixture.database)) as db:
            digest = hashlib.sha256(self.runner._v223_storage_schema_manifest(db)).digest()
        self.assertFalse(self.check(expected_schema_digest=digest))

    def test_missing_database_does_not_create_file(self):
        from pathlib import Path
        missing = str(Path(self.fixture.database).with_name("missing.sqlite"))
        self.assertFalse(self.check(database=missing))
        self.assertFalse(Path(missing).exists())


class MandatorySchemaBindingV224Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = StorageWriterFencingV222Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.assertTrue(self.fixture.install())
        with closing(sqlite3.connect(self.fixture.database)) as db:
            self.pin = hashlib.sha256(self.runner._v223_storage_schema_manifest(db)).digest()

    def advance(self, **changes):
        args = dict(self.fixture.args, database=self.fixture.database,
                    initial_registry=self.fixture.args["previous"],
                    initial_digest=self.fixture.args["previous_digest"],
                    initial_generation=2, expected_schema_digest=self.pin)
        return self.runner.advance_attested_governance_checkpoint(**dict(args, **changes))

    def test_valid_attested_writer(self):
        self.assertTrue(self.advance())
        self.assertEqual(self.fixture.head(), 3)

    def test_wrong_schema_pin(self):
        self.assertFalse(self.advance(expected_schema_digest=bytes(32)))
        self.assertEqual(self.fixture.head(), 2)

    def test_extra_table_denies_writer(self):
        self.fixture.sql("CREATE TABLE unexpected (x INTEGER)")
        self.assertFalse(self.advance())
        self.assertEqual(self.fixture.head(), 2)

    def test_missing_trigger_denies_writer(self):
        self.fixture.sql("DROP TRIGGER pp_v222_head_update")
        self.assertFalse(self.advance())

    def test_schema_postcheck_failure_rolls_back(self):
        with patch.object(self.runner, "_v224_schema_locked", side_effect=[True, False]):
            self.assertFalse(self.advance())
        self.assertEqual(self.fixture.head(), 2)
        self.assertEqual(self.fixture.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(0,)])

    def test_replay_denied(self):
        self.assertTrue(self.advance())
        self.assertFalse(self.advance())

    def test_concurrent_writers(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.advance(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])

    def test_wrong_quorum_denied(self):
        self.assertFalse(self.advance(signatures=(bytes(64), bytes(64))))


class SchemaAttestedEvidenceV224Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = MandatoryHistoricalAuditV221Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        args = self.fixture.args
        self.assertTrue(self.runner.install_governance_writer_fence(
            args["database"], args["initial_registry"], args["initial_digest"],
            initial_generation=args["initial_generation"],
            expected_final_generation=args["expected_generation"],
            expected_final_digest=args["expected_registry_digest"],
            expected_registry_id=args["expected_registry_id"],
            governance_pins=args["governance_pins"]))
        with closing(sqlite3.connect(args["database"])) as db:
            pin = hashlib.sha256(self.runner._v223_storage_schema_manifest(db)).digest()
        self.args = dict(args, expected_schema_digest=pin)

    def check(self, **changes):
        return self.runner.verify_schema_attested_external_evidence(**dict(self.args, **changes))

    def test_valid_schema_history_and_evidence(self):
        self.assertIs(self.check(), True)

    def test_missing_fence_denies_before_evidence_check(self):
        self.fixture.sql("DROP TRIGGER pp_v222_head_update")
        with patch.object(self.runner, "verify_registered_external_evidence",
                          wraps=self.runner.verify_registered_external_evidence) as verify:
            self.assertFalse(self.check())
            verify.assert_not_called()

    def test_bad_evidence_denied(self):
        self.assertFalse(self.check(signature=bytes(64)))

    def test_bad_schema_pin_denied(self):
        self.assertFalse(self.check(expected_schema_digest=bytes(32)))

    def test_non_boolean_attestation_denied(self):
        with patch.object(self.runner, "attest_governance_storage_schema", return_value=1):
            self.assertFalse(self.check())


class WriterProtocolRevocationV225Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = MandatorySchemaBindingV224Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.fixture
        self.old_pin = self.fixture.pin
        # Construct a synthetic target catalog on an isolated copy, never on the live store.
        with closing(sqlite3.connect(self.store.database)) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V222_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V225_FENCE_SQL:
                    target.execute(sql)
                self.new_pin = hashlib.sha256(
                    self.runner._v223_storage_schema_manifest(target)).digest()

    def migrate(self, **changes):
        args = dict(database=self.store.database,
                    previous_schema_digest=self.old_pin,
                    successor_schema_digest=self.new_pin,
                    initial_registry=self.store.args["previous"],
                    initial_digest=self.store.args["previous_digest"],
                    initial_generation=2, expected_final_generation=2,
                    expected_final_digest=self.store.args["previous_digest"],
                    expected_registry_id="recovery", governance_pins=self.store.fixture.pins)
        return self.runner.migrate_governance_writer_protocol(**dict(args, **changes))

    def advance(self, **changes):
        args = dict(self.store.args, database=self.store.database,
                    initial_registry=self.store.args["previous"],
                    initial_digest=self.store.args["previous_digest"],
                    initial_generation=2, expected_schema_digest=self.new_pin)
        return self.runner.advance_protocol_bound_governance_checkpoint(**dict(args, **changes))

    def triggers(self):
        return self.store.sql("SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name")

    def test_migration_and_new_writer(self):
        self.assertTrue(self.migrate())
        self.assertTrue(self.advance())
        self.assertEqual(self.store.head(), 3)

    def test_unmigrated_store_denies_new_writer(self):
        self.assertFalse(self.advance())
        self.assertEqual(self.store.head(), 2)

    def test_v224_writer_revoked(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.fixture.advance(expected_schema_digest=self.new_pin))
        self.assertEqual(self.store.head(), 2)

    def test_v222_writer_revoked(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.store.advance())

    def test_v219_writer_revoked(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.runner.advance_governance_checkpoint(
            **dict(self.store.args, database=self.store.database)))

    def test_wrong_target_pin_rolls_back_migration(self):
        before = self.triggers()
        self.assertFalse(self.migrate(successor_schema_digest=bytes(32)))
        self.assertEqual(self.triggers(), before)
        self.assertTrue(self.fixture.advance())

    def test_wrong_source_pin_denied(self):
        before = self.triggers()
        self.assertFalse(self.migrate(previous_schema_digest=bytes(32)))
        self.assertEqual(self.triggers(), before)

    def test_wrong_history_anchor_denied(self):
        self.assertFalse(self.migrate(expected_final_digest=bytes(32)))

    def test_repeated_migration_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.migrate())

    def test_old_connection_function_cannot_write(self):
        import sqlite3
        from contextlib import closing
        self.assertTrue(self.migrate())
        with closing(sqlite3.connect(self.store.database)) as db:
            db.create_function("pp_v222_writer", 0, lambda: 1)
            with self.assertRaises(sqlite3.Error):
                db.execute("UPDATE pp_governance_checkpoint_v218 SET generation=9")
        self.assertEqual(self.store.head(), 2)

    def test_missing_new_trigger_denies_writer(self):
        self.assertTrue(self.migrate())
        self.store.sql("DROP TRIGGER pp_v225_head_update")
        self.assertFalse(self.advance())

    def test_concurrent_new_writers(self):
        from concurrent.futures import ThreadPoolExecutor
        self.assertTrue(self.migrate())
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.advance(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])

    def test_new_writer_postcheck_rolls_back(self):
        self.assertTrue(self.migrate())
        with patch.object(self.runner, "_v225_schema_locked", side_effect=[True, False]):
            self.assertFalse(self.advance())
        self.assertEqual(self.store.head(), 2)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(0,)])


class ProtocolAwareEvidenceV226Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = SchemaAttestedEvidenceV224Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.args = dict(self.fixture.args)
        self.gov = self.fixture.fixture.fixture
        old_pin = self.args["expected_schema_digest"]
        with closing(sqlite3.connect(self.args["database"])) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V222_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V225_FENCE_SQL:
                    target.execute(sql)
                new_pin = hashlib.sha256(
                    self.runner._v223_storage_schema_manifest(target)).digest()
        self.assertTrue(self.runner.migrate_governance_writer_protocol(
            self.args["database"], old_pin, new_pin,
            initial_registry=self.args["initial_registry"],
            initial_digest=self.args["initial_digest"],
            initial_generation=self.args["initial_generation"],
            expected_final_generation=self.args["expected_generation"],
            expected_final_digest=self.args["expected_registry_digest"],
            expected_registry_id=self.args["expected_registry_id"],
            governance_pins=self.args["governance_pins"]))
        self.args.update(previous_schema_digest=old_pin, expected_schema_digest=new_pin,
                         migration_generation=self.args["expected_generation"],
                         migration_digest=self.args["expected_registry_digest"],
                         migration_keys=self.gov.public)
        self.args["migration_signatures"] = self.sign_migration()

    def sign_migration(self, **changes):
        args = dict(self.args, **changes)
        record = {"schema": "palaco-pp-protocol-migration-v1",
                  "source_protocol": 222, "target_protocol": 225,
                  "registry_id": args["expected_registry_id"],
                  "generation": args["migration_generation"],
                  "checkpoint_sha256": args["migration_digest"].hex(),
                  "source_schema_sha256": args["previous_schema_digest"].hex(),
                  "target_schema_sha256": args["expected_schema_digest"].hex(),
                  "governance_sha256": sorted(p.hex() for p in args["governance_pins"]),
                  "threshold": 2}
        message = b"PALACO-PP:PROTOCOL-MIGRATION:v1\x00" + self.gov.encode(record)
        return tuple(k.sign(message) for k in self.gov.keys)

    def check(self, **changes):
        return self.runner.verify_protocol_bound_external_evidence(**dict(self.args, **changes))

    def test_valid_migrated_store_and_evidence(self):
        self.assertIs(self.check(), True)

    def test_old_reader_denies_migrated_store(self):
        self.assertFalse(self.fixture.check(expected_schema_digest=self.args["expected_schema_digest"]))

    def test_missing_signature_denied(self):
        self.assertFalse(self.check(migration_signatures=self.args["migration_signatures"][:1]))

    def test_either_bad_signature_denied(self):
        a, b = self.args["migration_signatures"]
        self.assertFalse(self.check(migration_signatures=(bytes(64), b)))
        self.assertFalse(self.check(migration_signatures=(a, bytes(64))))

    def test_duplicate_governance_key_denied(self):
        self.assertFalse(self.check(migration_keys=(self.gov.public[0],) * 2))

    def test_source_schema_binding(self):
        self.assertFalse(self.check(previous_schema_digest=bytes(32)))

    def test_target_schema_binding(self):
        self.assertFalse(self.check(expected_schema_digest=bytes(32)))

    def test_registry_identity_binding(self):
        self.assertFalse(self.check(expected_registry_id="other"))

    def test_signed_wrong_checkpoint_denied(self):
        changes = dict(migration_digest=bytes(32))
        self.assertFalse(self.check(**changes, migration_signatures=self.sign_migration(**changes)))

    def test_signed_future_generation_denied(self):
        changes = dict(migration_generation=4)
        self.assertFalse(self.check(**changes, migration_signatures=self.sign_migration(**changes)))

    def test_signed_initial_checkpoint_accepted(self):
        changes = dict(migration_generation=self.args["initial_generation"],
                       migration_digest=self.args["initial_digest"])
        self.assertTrue(self.check(**changes, migration_signatures=self.sign_migration(**changes)))

    def test_missing_protocol_trigger_denied(self):
        self.fixture.fixture.sql("DROP TRIGGER pp_v225_head_update")
        self.assertFalse(self.check())

    def test_tampered_evidence_denied(self):
        self.assertFalse(self.check(signature=bytes(64)))

    def test_tampered_history_denied(self):
        self.fixture.fixture.sql("DROP TRIGGER pp_v225_journal_update")
        self.fixture.fixture.sql("UPDATE pp_governance_journal_v219 SET signature_a=zeroblob(64)")
        self.assertFalse(self.check())


class AtomicMigrationReceiptV227Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = WriterProtocolRevocationV225Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.gov = self.store.fixture
        self.source = self.fixture.old_pin
        with closing(sqlite3.connect(self.store.database)) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V222_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V225_FENCE_SQL + self.runner._V227_RECEIPT_SQL:
                    target.execute(sql)
                self.target = hashlib.sha256(
                    self.runner._v223_storage_schema_manifest(target)).digest()
        self.args = dict(database=self.store.database,
                         previous_schema_digest=self.source,
                         successor_schema_digest=self.target,
                         initial_registry=self.store.args["previous"],
                         initial_digest=self.store.args["previous_digest"],
                         initial_generation=2, expected_final_generation=2,
                         expected_final_digest=self.store.args["previous_digest"],
                         expected_registry_id="recovery", governance_pins=self.gov.pins)
        self.signatures = self.sign()

    def sign(self, **changes):
        args = dict(self.args, **changes)
        record = {"schema": "palaco-pp-protocol-migration-v1",
                  "source_protocol": 222, "target_protocol": 225,
                  "registry_id": args["expected_registry_id"],
                  "generation": args["expected_final_generation"],
                  "checkpoint_sha256": args["expected_final_digest"].hex(),
                  "source_schema_sha256": args["previous_schema_digest"].hex(),
                  "target_schema_sha256": args["successor_schema_digest"].hex(),
                  "governance_sha256": sorted(p.hex() for p in args["governance_pins"]),
                  "threshold": 2}
        message = b"PALACO-PP:PROTOCOL-MIGRATION:v1\x00" + self.gov.encode(record)
        return tuple(k.sign(message) for k in self.gov.keys)

    def migrate(self, **changes):
        args = dict(self.args, signatures=self.signatures, governance_keys=self.gov.public)
        return self.runner.migrate_with_signed_execution_receipt(**dict(args, **changes))

    def audit(self, **changes):
        args = dict(self.args, migration_generation=2,
                    migration_digest=self.args["expected_final_digest"])
        return self.runner.audit_signed_migration_execution_receipt(**dict(args, **changes))

    def test_atomic_migration_and_receipt(self):
        self.assertTrue(self.migrate())
        self.assertTrue(self.audit())
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_protocol_migration_v227"), [(1,)])

    def test_unmigrated_store_denied(self):
        self.assertFalse(self.audit())

    def test_invalid_quorum_leaves_old_schema(self):
        before = self.fixture.triggers()
        self.assertFalse(self.migrate(signatures=(bytes(64), self.signatures[1])))
        self.assertEqual(self.fixture.triggers(), before)

    def test_signed_wrong_target_rolls_back(self):
        changes = dict(successor_schema_digest=bytes(32))
        before = self.fixture.triggers()
        self.assertFalse(self.migrate(**changes, signatures=self.sign(**changes)))
        self.assertEqual(self.fixture.triggers(), before)
        self.assertEqual(self.store.sql(
            "SELECT count(*) FROM sqlite_master WHERE name='pp_protocol_migration_v227'"), [(0,)])

    def test_postcheck_failure_rolls_back_receipt_and_schema(self):
        before = self.fixture.triggers()
        with patch.object(self.runner, "_v225_schema_locked", side_effect=[True, False]):
            self.assertFalse(self.migrate())
        self.assertEqual(self.fixture.triggers(), before)
        self.assertEqual(self.store.sql(
            "SELECT count(*) FROM sqlite_master WHERE name='pp_protocol_migration_v227'"), [(0,)])

    def test_repeat_migration_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.migrate())
        self.assertTrue(self.audit())

    def test_receipt_mutation_and_deletion_blocked(self):
        import sqlite3
        self.assertTrue(self.migrate())
        for sql in ("UPDATE pp_protocol_migration_v227 SET generation=9",
                    "DELETE FROM pp_protocol_migration_v227"):
            with self.assertRaises(sqlite3.Error):
                self.store.sql(sql)
        self.assertTrue(self.audit())

    def test_wrong_expected_migration_checkpoint(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.audit(migration_digest=bytes(32)))

    def test_wrong_expected_source_schema(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.audit(previous_schema_digest=bytes(32)))

    def test_missing_receipt_trigger_denied(self):
        self.assertTrue(self.migrate())
        self.store.sql("DROP TRIGGER pp_v227_receipt_update")
        self.assertFalse(self.audit())

    def test_receipt_survives_subsequent_valid_transition(self):
        self.assertTrue(self.migrate())
        self.assertTrue(self.fixture.advance(expected_schema_digest=self.target))
        self.assertTrue(self.audit(expected_final_generation=3,
                                   expected_final_digest=self.store.args["successor_digest"]))

    def test_missing_or_changed_history_denied(self):
        self.assertTrue(self.migrate())
        self.assertTrue(self.fixture.advance(expected_schema_digest=self.target))
        self.store.sql("DROP TRIGGER pp_v225_journal_delete")
        self.store.sql("DELETE FROM pp_governance_journal_v219")
        self.assertFalse(self.audit(expected_final_generation=3,
                                    expected_final_digest=self.store.args["successor_digest"]))


class MandatoryMigrationReceiptV228Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = SchemaAttestedEvidenceV224Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.args = dict(self.fixture.args)
        self.gov = self.fixture.fixture.fixture
        source_pin = self.args["expected_schema_digest"]
        with closing(sqlite3.connect(self.args["database"])) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V222_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V225_FENCE_SQL + self.runner._V227_RECEIPT_SQL:
                    target.execute(sql)
                target_pin = hashlib.sha256(
                    self.runner._v223_storage_schema_manifest(target)).digest()
        record = {"schema": "palaco-pp-protocol-migration-v1",
                  "source_protocol": 222, "target_protocol": 225,
                  "registry_id": self.args["expected_registry_id"],
                  "generation": self.args["expected_generation"],
                  "checkpoint_sha256": self.args["expected_registry_digest"].hex(),
                  "source_schema_sha256": source_pin.hex(),
                  "target_schema_sha256": target_pin.hex(),
                  "governance_sha256": sorted(p.hex() for p in self.args["governance_pins"]),
                  "threshold": 2}
        message = b"PALACO-PP:PROTOCOL-MIGRATION:v1\x00" + self.gov.encode(record)
        self.assertTrue(self.runner.migrate_with_signed_execution_receipt(
            self.args["database"], source_pin, target_pin,
            tuple(k.sign(message) for k in self.gov.keys), self.gov.public,
            initial_registry=self.args["initial_registry"],
            initial_digest=self.args["initial_digest"],
            initial_generation=self.args["initial_generation"],
            expected_final_generation=self.args["expected_generation"],
            expected_final_digest=self.args["expected_registry_digest"],
            expected_registry_id=self.args["expected_registry_id"],
            governance_pins=self.args["governance_pins"]))
        self.args.update(previous_schema_digest=source_pin, expected_schema_digest=target_pin,
                         migration_generation=self.args["expected_generation"],
                         migration_digest=self.args["expected_registry_digest"])

    def check(self, **changes):
        return self.runner.verify_receipt_bound_external_evidence(**dict(self.args, **changes))

    def sql(self, statement, params=()):
        return self.fixture.fixture.sql(statement, params)

    def pin(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.args["database"])) as db:
            return hashlib.sha256(self.runner._v223_storage_schema_manifest(db)).digest()

    def test_valid_receipt_bound_evidence(self):
        self.assertIs(self.check(), True)

    def test_wrong_migration_generation(self):
        self.assertFalse(self.check(migration_generation=2))

    def test_wrong_migration_digest(self):
        self.assertFalse(self.check(migration_digest=bytes(32)))

    def test_wrong_source_schema(self):
        self.assertFalse(self.check(previous_schema_digest=bytes(32)))

    def test_wrong_target_schema(self):
        self.assertFalse(self.check(expected_schema_digest=bytes(32)))

    def test_receipt_missing_denied_before_evidence(self):
        self.sql("DROP TRIGGER pp_v227_receipt_delete")
        self.sql("DELETE FROM pp_protocol_migration_v227")
        with patch.object(self.runner, "verify_registered_external_evidence",
                          wraps=self.runner.verify_registered_external_evidence) as verify:
            self.assertFalse(self.check())
            verify.assert_not_called()

    def test_missing_receipt_trigger_even_with_new_pin(self):
        self.sql("DROP TRIGGER pp_v227_receipt_update")
        self.assertFalse(self.check(expected_schema_digest=self.pin()))

    def test_receipt_verifier_failure_denied(self):
        with patch.object(self.runner, "verify_signed_protocol_migration", return_value=False):
            self.assertFalse(self.check())

    def test_non_boolean_receipt_verdict_denied(self):
        with patch.object(self.runner, "_v228_receipt_locked", return_value=1):
            self.assertFalse(self.check())

    def test_historical_audit_failure_denied(self):
        with patch.object(self.runner, "_v222_audit_locked", return_value=False):
            self.assertFalse(self.check())

    def test_invalid_evidence_signature(self):
        self.assertFalse(self.check(signature=bytes(64)))

    def test_wrong_registry_context(self):
        self.assertFalse(self.check(expected_registry_id="other"))

    def test_receipt_and_audit_share_connection(self):
        with patch.object(self.runner, "_v222_audit_locked",
                          wraps=self.runner._v222_audit_locked) as audit:
            with patch.object(self.runner, "_v228_receipt_locked",
                              wraps=self.runner._v228_receipt_locked) as receipt:
                self.assertTrue(self.check())
                self.assertIs(audit.call_args.args[0], receipt.call_args.args[0])


class WriterReceiptContinuityV229Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = AtomicMigrationReceiptV227Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.assertTrue(self.fixture.migrate())
        self.args = dict(self.store.args, database=self.store.database,
                         initial_registry=self.store.args["previous"],
                         initial_digest=self.store.args["previous_digest"],
                         initial_generation=2, expected_schema_digest=self.fixture.target,
                         previous_schema_digest=self.fixture.source,
                         migration_generation=2,
                         migration_digest=self.store.args["previous_digest"])

    def advance(self, **changes):
        return self.runner.advance_receipt_bound_governance_checkpoint(**dict(self.args, **changes))

    def receipt(self):
        return self.store.sql("SELECT * FROM pp_protocol_migration_v227")

    def test_valid_writer_preserves_receipt(self):
        before = self.receipt()
        self.assertTrue(self.advance())
        self.assertEqual(self.store.head(), 3)
        self.assertEqual(self.receipt(), before)
        self.assertTrue(self.fixture.audit(expected_final_generation=3,
                                          expected_final_digest=self.args["successor_digest"]))

    def test_wrong_migration_digest_denied(self):
        self.assertFalse(self.advance(migration_digest=bytes(32)))
        self.assertEqual(self.store.head(), 2)

    def test_future_migration_generation_denied(self):
        self.assertFalse(self.advance(migration_generation=3))
        self.assertEqual(self.store.head(), 2)

    def test_wrong_source_schema_denied(self):
        self.assertFalse(self.advance(previous_schema_digest=bytes(32)))

    def test_wrong_target_schema_denied(self):
        self.assertFalse(self.advance(expected_schema_digest=bytes(32)))

    def test_missing_receipt_denied(self):
        self.store.sql("DROP TRIGGER pp_v227_receipt_delete")
        self.store.sql("DELETE FROM pp_protocol_migration_v227")
        self.assertFalse(self.advance())
        self.assertEqual(self.store.head(), 2)

    def test_precheck_failure_denies_write(self):
        with patch.object(self.runner, "_v228_receipt_locked", return_value=False):
            self.assertFalse(self.advance())
        self.assertEqual(self.store.head(), 2)

    def test_postcheck_failure_rolls_back_both(self):
        before = self.receipt()
        with patch.object(self.runner, "_v228_receipt_locked", side_effect=[True, False]):
            self.assertFalse(self.advance())
        self.assertEqual(self.store.head(), 2)
        self.assertEqual(self.receipt(), before)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(0,)])

    def test_non_boolean_receipt_verdict_denied(self):
        with patch.object(self.runner, "_v228_receipt_locked", return_value=1):
            self.assertFalse(self.advance())
        self.assertEqual(self.store.head(), 2)

    def test_same_transaction_for_both_receipt_checks(self):
        with patch.object(self.runner, "_v228_receipt_locked",
                          wraps=self.runner._v228_receipt_locked) as check:
            self.assertTrue(self.advance())
            self.assertEqual(check.call_count, 2)
            self.assertIs(check.call_args_list[0].args[0], check.call_args_list[1].args[0])
            self.assertEqual([call.kwargs["expected_generation"]
                              for call in check.call_args_list], [2, 3])

    def test_concurrent_writers(self):
        from concurrent.futures import ThreadPoolExecutor
        before = self.receipt()
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.advance(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        self.assertEqual(self.receipt(), before)

    def test_replay_denied(self):
        self.assertTrue(self.advance())
        self.assertFalse(self.advance())

    def test_invalid_quorum_denied(self):
        self.assertFalse(self.advance(signatures=(bytes(64), bytes(64))))
        self.assertEqual(self.store.head(), 2)


class ReceiptWriterEpochV230Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = WriterReceiptContinuityV229Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.old = self.fixture.args["expected_schema_digest"]
        with closing(sqlite3.connect(self.store.database)) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V225_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V230_FENCE_SQL:
                    target.execute(sql)
                self.new = hashlib.sha256(
                    self.runner._v223_storage_schema_manifest(target)).digest()

    def migrate(self, **changes):
        old = self.fixture.args
        args = dict(database=self.store.database, receipt_schema_digest=self.old,
                    successor_schema_digest=self.new, previous_schema_digest=old["previous_schema_digest"],
                    initial_registry=old["initial_registry"], initial_digest=old["initial_digest"],
                    initial_generation=2, expected_final_generation=2,
                    expected_final_digest=old["previous_digest"], expected_registry_id="recovery",
                    governance_pins=old["expected_governance_digests"],
                    migration_generation=old["migration_generation"], migration_digest=old["migration_digest"])
        return self.runner.migrate_receipt_writer_epoch(**dict(args, **changes))

    def advance(self, **changes):
        args = dict(self.fixture.args, expected_schema_digest=self.new, receipt_schema_digest=self.old)
        return self.runner.advance_epoch_bound_governance_checkpoint(**dict(args, **changes))

    def test_epoch_migration_preserves_receipt_and_allows_advance(self):
        before = self.fixture.receipt()
        self.assertTrue(self.migrate())
        self.assertTrue(self.advance())
        self.assertEqual(self.store.head(), 3)
        self.assertEqual(self.fixture.receipt(), before)

    def test_old_receipt_writer_revoked(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.fixture.advance(expected_schema_digest=self.new))
        self.assertEqual(self.store.head(), 2)

    def test_old_protocol_writer_revoked(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.fixture.fixture.fixture.advance(expected_schema_digest=self.new))

    def test_unmigrated_store_denies_epoch_writer(self):
        self.assertFalse(self.advance())

    def test_bad_target_pin_rolls_back(self):
        before = self.fixture.receipt()
        self.assertFalse(self.migrate(successor_schema_digest=bytes(32)))
        self.assertEqual(self.fixture.receipt(), before)
        self.assertTrue(self.fixture.advance())

    def test_bad_receipt_anchor_denies_migration(self):
        self.assertFalse(self.migrate(migration_digest=bytes(32)))
        self.assertTrue(self.fixture.advance())

    def test_repeat_migration_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.migrate())

    def test_receipt_postcheck_failure_rolls_back_migration(self):
        with patch.object(self.runner, "_v228_receipt_locked", side_effect=[True, False]):
            self.assertFalse(self.migrate())
        self.assertTrue(self.fixture.advance())

    def test_wrong_historical_schema_pin_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.advance(receipt_schema_digest=bytes(32)))

    def test_writer_postcheck_rolls_back(self):
        self.assertTrue(self.migrate())
        with patch.object(self.runner, "_v228_receipt_locked", side_effect=[True, False]):
            self.assertFalse(self.advance())
        self.assertEqual(self.store.head(), 2)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(0,)])

    def test_concurrent_epoch_writers(self):
        from concurrent.futures import ThreadPoolExecutor
        self.assertTrue(self.migrate())
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.advance(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])

    def test_old_connection_capability_denied(self):
        import sqlite3
        from contextlib import closing
        self.assertTrue(self.migrate())
        with closing(sqlite3.connect(self.store.database)) as db:
            db.create_function("pp_v225_writer", 0, lambda: 1)
            with self.assertRaises(sqlite3.Error):
                db.execute("UPDATE pp_governance_checkpoint_v218 SET generation=9")
        self.assertEqual(self.store.head(), 2)


class SignedWriterEpochV231Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = MandatoryMigrationReceiptV228Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.gov = self.fixture.gov
        self.args = dict(self.fixture.args)
        source_pin = self.args["expected_schema_digest"]
        with closing(sqlite3.connect(self.args["database"])) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V225_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V230_FENCE_SQL:
                    target.execute(sql)
                target_pin = hashlib.sha256(
                    self.runner._v223_storage_schema_manifest(target)).digest()
        self.assertTrue(self.runner.migrate_receipt_writer_epoch(
            self.args["database"], source_pin, target_pin,
            previous_schema_digest=self.args["previous_schema_digest"],
            initial_registry=self.args["initial_registry"],
            initial_digest=self.args["initial_digest"],
            initial_generation=self.args["initial_generation"],
            expected_final_generation=self.args["expected_generation"],
            expected_final_digest=self.args["expected_registry_digest"],
            expected_registry_id=self.args["expected_registry_id"],
            governance_pins=self.args["governance_pins"],
            migration_generation=self.args["migration_generation"],
            migration_digest=self.args["migration_digest"]))
        self.args.update(receipt_schema_digest=source_pin, expected_schema_digest=target_pin,
                         epoch_generation=self.args["expected_generation"],
                         epoch_digest=self.args["expected_registry_digest"],
                         epoch_keys=self.gov.public)
        self.args["epoch_signatures"] = self.sign()

    def sign(self, **changes):
        args = dict(self.args, **changes)
        record = {"schema": "palaco-pp-writer-epoch-v1",
                  "source_epoch": 225, "target_epoch": 230,
                  "registry_id": args["expected_registry_id"],
                  "generation": args["epoch_generation"],
                  "checkpoint_sha256": args["epoch_digest"].hex(),
                  "migration_generation": args["migration_generation"],
                  "migration_sha256": args["migration_digest"].hex(),
                  "source_schema_sha256": args["receipt_schema_digest"].hex(),
                  "target_schema_sha256": args["expected_schema_digest"].hex(),
                  "governance_sha256": sorted(p.hex() for p in args["governance_pins"]),
                  "threshold": 2}
        message = b"PALACO-PP:WRITER-EPOCH:v1\x00" + self.gov.encode(record)
        return tuple(k.sign(message) for k in self.gov.keys)

    def check(self, **changes):
        return self.runner.verify_epoch_bound_external_evidence(**dict(self.args, **changes))

    def test_valid_epoch_and_evidence(self):
        self.assertIs(self.check(), True)

    def test_old_reader_denies_new_epoch(self):
        self.assertFalse(self.fixture.check(expected_schema_digest=self.args["expected_schema_digest"]))

    def test_missing_signature_denied(self):
        self.assertFalse(self.check(epoch_signatures=self.args["epoch_signatures"][:1]))

    def test_either_invalid_signature_denied(self):
        a, b = self.args["epoch_signatures"]
        self.assertFalse(self.check(epoch_signatures=(bytes(64), b)))
        self.assertFalse(self.check(epoch_signatures=(a, bytes(64))))

    def test_duplicate_governance_key_denied(self):
        self.assertFalse(self.check(epoch_keys=(self.gov.public[0],) * 2))

    def test_source_schema_binding(self):
        self.assertFalse(self.check(receipt_schema_digest=bytes(32)))

    def test_target_schema_binding(self):
        self.assertFalse(self.check(expected_schema_digest=bytes(32)))

    def test_migration_digest_binding(self):
        self.assertFalse(self.check(migration_digest=bytes(32)))

    def test_registry_identity_binding(self):
        self.assertFalse(self.check(expected_registry_id="other"))

    def test_signed_wrong_epoch_checkpoint_denied(self):
        changes = dict(epoch_digest=bytes(32))
        self.assertFalse(self.check(**changes, epoch_signatures=self.sign(**changes)))

    def test_signed_future_epoch_denied(self):
        changes = dict(epoch_generation=self.args["expected_generation"] + 1)
        self.assertFalse(self.check(**changes, epoch_signatures=self.sign(**changes)))

    def test_signed_epoch_before_migration_denied(self):
        changes = dict(epoch_generation=self.args["migration_generation"] - 1)
        self.assertFalse(self.check(**changes, epoch_signatures=self.sign(**changes)))

    def test_missing_epoch_trigger_denied(self):
        self.fixture.sql("DROP TRIGGER pp_v230_head_update")
        self.assertFalse(self.check())

    def test_missing_receipt_denied(self):
        self.fixture.sql("DROP TRIGGER pp_v227_receipt_delete")
        self.fixture.sql("DELETE FROM pp_protocol_migration_v227")
        self.assertFalse(self.check())

    def test_invalid_evidence_denied(self):
        self.assertFalse(self.check(signature=bytes(64)))


class AtomicEpochReceiptV232Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = ReceiptWriterEpochV230Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.gov = self.store.fixture
        old = self.fixture.fixture.args
        with closing(sqlite3.connect(self.store.database)) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V225_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V230_FENCE_SQL + self.runner._V232_RECEIPT_SQL:
                    target.execute(sql)
                self.target = hashlib.sha256(
                    self.runner._v223_storage_schema_manifest(target)).digest()
        self.args = dict(database=self.store.database,
                         receipt_schema_digest=self.fixture.old,
                         successor_schema_digest=self.target,
                         previous_schema_digest=old["previous_schema_digest"],
                         initial_registry=old["initial_registry"], initial_digest=old["initial_digest"],
                         initial_generation=2, expected_final_generation=2,
                         expected_final_digest=old["previous_digest"],
                         expected_registry_id="recovery", governance_pins=self.gov.pins,
                         migration_generation=old["migration_generation"],
                         migration_digest=old["migration_digest"])
        self.signatures = self.sign()

    def sign(self, **changes):
        args = dict(self.args, **changes)
        record = {"schema": "palaco-pp-writer-epoch-v1",
                  "source_epoch": 225, "target_epoch": 230,
                  "registry_id": args["expected_registry_id"],
                  "generation": args["expected_final_generation"],
                  "checkpoint_sha256": args["expected_final_digest"].hex(),
                  "migration_generation": args["migration_generation"],
                  "migration_sha256": args["migration_digest"].hex(),
                  "source_schema_sha256": args["receipt_schema_digest"].hex(),
                  "target_schema_sha256": args["successor_schema_digest"].hex(),
                  "governance_sha256": sorted(p.hex() for p in args["governance_pins"]),
                  "threshold": 2}
        message = b"PALACO-PP:WRITER-EPOCH:v1\x00" + self.gov.encode(record)
        return tuple(k.sign(message) for k in self.gov.keys)

    def migrate(self, **changes):
        args = dict(self.args, epoch_signatures=self.signatures, epoch_keys=self.gov.public)
        return self.runner.migrate_with_signed_epoch_receipt(**dict(args, **changes))

    def audit(self, **changes):
        args = dict(self.args)
        args["expected_schema_digest"] = args.pop("successor_schema_digest")
        args.update(epoch_generation=2, epoch_digest=args["expected_final_digest"])
        return self.runner.audit_dual_migration_lineage(**dict(args, **changes))

    def receipts(self):
        return self.store.sql("SELECT * FROM pp_protocol_migration_v227")

    def test_atomic_epoch_migration_and_dual_lineage(self):
        before = self.receipts()
        self.assertTrue(self.migrate())
        self.assertTrue(self.audit())
        self.assertEqual(self.receipts(), before)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_epoch_receipt_v232"), [(1,)])

    def test_unmigrated_store_denied(self):
        self.assertFalse(self.audit())

    def test_invalid_signature_preserves_source(self):
        before = self.receipts()
        self.assertFalse(self.migrate(epoch_signatures=(bytes(64), self.signatures[1])))
        self.assertEqual(self.receipts(), before)
        self.assertTrue(self.fixture.fixture.advance())

    def test_signed_wrong_target_rolls_back(self):
        changes = dict(successor_schema_digest=bytes(32))
        self.assertFalse(self.migrate(**changes, epoch_signatures=self.sign(**changes)))
        self.assertEqual(self.store.sql(
            "SELECT count(*) FROM sqlite_master WHERE name='pp_epoch_receipt_v232'"), [(0,)])
        self.assertTrue(self.fixture.fixture.advance())

    def test_receipt_postcheck_failure_rolls_back(self):
        with patch.object(self.runner, "_v232_epoch_receipt_locked", return_value=False):
            self.assertFalse(self.migrate())
        self.assertEqual(self.store.sql(
            "SELECT count(*) FROM sqlite_master WHERE name='pp_epoch_receipt_v232'"), [(0,)])
        self.assertTrue(self.fixture.fixture.advance())

    def test_repeat_migration_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.migrate())
        self.assertTrue(self.audit())

    def test_epoch_receipt_mutation_and_deletion_blocked(self):
        import sqlite3
        self.assertTrue(self.migrate())
        for sql in ("UPDATE pp_epoch_receipt_v232 SET generation=9",
                    "DELETE FROM pp_epoch_receipt_v232"):
            with self.assertRaises(sqlite3.Error):
                self.store.sql(sql)
        self.assertTrue(self.audit())

    def test_wrong_expected_epoch_digest_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.audit(epoch_digest=bytes(32)))

    def test_wrong_expected_migration_digest_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.audit(migration_digest=bytes(32)))

    def test_missing_epoch_trigger_denied(self):
        self.assertTrue(self.migrate())
        self.store.sql("DROP TRIGGER pp_v232_epoch_update")
        self.assertFalse(self.audit())

    def test_both_receipts_survive_valid_advancement(self):
        self.assertTrue(self.migrate())
        before = self.store.sql("SELECT * FROM pp_epoch_receipt_v232")
        self.assertTrue(self.fixture.advance(expected_schema_digest=self.target))
        self.assertEqual(self.store.sql("SELECT * FROM pp_epoch_receipt_v232"), before)
        self.assertTrue(self.audit(expected_final_generation=3,
                                   expected_final_digest=self.store.args["successor_digest"]))

    def test_unsigned_epoch_migration_not_sufficient(self):
        self.assertTrue(self.fixture.migrate())
        self.assertFalse(self.audit(expected_schema_digest=self.fixture.new))


class DualLineageWriterV233Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = AtomicEpochReceiptV232Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.assertTrue(self.fixture.migrate())
        self.args = dict(self.fixture.fixture.fixture.args,
                         expected_schema_digest=self.fixture.target,
                         receipt_schema_digest=self.fixture.args["receipt_schema_digest"],
                         epoch_generation=2, epoch_digest=self.fixture.args["expected_final_digest"])

    def advance(self, **changes):
        return self.runner.advance_dual_lineage_governance_checkpoint(**dict(self.args, **changes))

    def test_valid_writer_preserves_both_receipts(self):
        before = self.fixture.receipts()
        epoch = self.store.sql("SELECT * FROM pp_epoch_receipt_v232")
        self.assertTrue(self.advance())
        self.assertEqual(self.fixture.receipts(), before)
        self.assertEqual(self.store.sql("SELECT * FROM pp_epoch_receipt_v232"), epoch)
        self.assertTrue(self.fixture.audit(expected_final_generation=3,
                                          expected_final_digest=self.args["successor_digest"]))

    def test_wrong_epoch_digest(self):
        self.assertFalse(self.advance(epoch_digest=bytes(32)))
        self.assertEqual(self.store.head(), 2)

    def test_future_epoch(self):
        self.assertFalse(self.advance(epoch_generation=3))

    def test_epoch_postcheck_rollback(self):
        with patch.object(self.runner, "_v232_epoch_receipt_locked", side_effect=[True, False]):
            self.assertFalse(self.advance())
        self.assertEqual(self.store.head(), 2)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(0,)])

    def test_migration_postcheck_rollback(self):
        with patch.object(self.runner, "_v228_receipt_locked", side_effect=[True, False]):
            self.assertFalse(self.advance())
        self.assertEqual(self.store.head(), 2)

    def test_non_boolean_epoch_verdict_denied(self):
        with patch.object(self.runner, "_v232_epoch_receipt_locked", return_value=1):
            self.assertFalse(self.advance())

    def test_missing_epoch_receipt_denied(self):
        self.store.sql("DROP TRIGGER pp_v232_epoch_delete")
        self.store.sql("DELETE FROM pp_epoch_receipt_v232")
        self.assertFalse(self.advance())

    def test_concurrent_writers(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.advance(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])


class DualLineageReaderV233Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = MandatoryMigrationReceiptV228Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.args = dict(self.fixture.args)
        source_pin = self.args["expected_schema_digest"]
        with closing(sqlite3.connect(self.args["database"])) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V225_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V230_FENCE_SQL + self.runner._V232_RECEIPT_SQL:
                    target.execute(sql)
                target_pin = hashlib.sha256(
                    self.runner._v223_storage_schema_manifest(target)).digest()
        gov = self.fixture.gov
        record = {"schema": "palaco-pp-writer-epoch-v1",
                  "source_epoch": 225, "target_epoch": 230,
                  "registry_id": self.args["expected_registry_id"],
                  "generation": self.args["expected_generation"],
                  "checkpoint_sha256": self.args["expected_registry_digest"].hex(),
                  "migration_generation": self.args["migration_generation"],
                  "migration_sha256": self.args["migration_digest"].hex(),
                  "source_schema_sha256": source_pin.hex(),
                  "target_schema_sha256": target_pin.hex(),
                  "governance_sha256": sorted(p.hex() for p in self.args["governance_pins"]),
                  "threshold": 2}
        message = b"PALACO-PP:WRITER-EPOCH:v1\x00" + gov.encode(record)
        self.assertTrue(self.runner.migrate_with_signed_epoch_receipt(
            self.args["database"], source_pin, target_pin,
            previous_schema_digest=self.args["previous_schema_digest"],
            initial_registry=self.args["initial_registry"], initial_digest=self.args["initial_digest"],
            initial_generation=self.args["initial_generation"],
            expected_final_generation=self.args["expected_generation"],
            expected_final_digest=self.args["expected_registry_digest"],
            expected_registry_id=self.args["expected_registry_id"],
            governance_pins=self.args["governance_pins"],
            migration_generation=self.args["migration_generation"],
            migration_digest=self.args["migration_digest"],
            epoch_signatures=tuple(k.sign(message) for k in gov.keys), epoch_keys=gov.public))
        self.args.update(receipt_schema_digest=source_pin, expected_schema_digest=target_pin,
                         epoch_generation=self.args["expected_generation"],
                         epoch_digest=self.args["expected_registry_digest"])

    def check(self, **changes):
        return self.runner.verify_dual_lineage_external_evidence(**dict(self.args, **changes))

    def test_valid_dual_lineage_evidence(self):
        self.assertIs(self.check(), True)

    def test_wrong_epoch_anchor(self):
        self.assertFalse(self.check(epoch_digest=bytes(32)))

    def test_wrong_migration_anchor(self):
        self.assertFalse(self.check(migration_digest=bytes(32)))

    def test_epoch_failure_precedes_evidence(self):
        with patch.object(self.runner, "_v232_epoch_receipt_locked", return_value=False):
            with patch.object(self.runner, "verify_registered_external_evidence") as verify:
                self.assertFalse(self.check())
                verify.assert_not_called()

    def test_invalid_evidence(self):
        self.assertFalse(self.check(signature=bytes(64)))

    def test_shared_snapshot(self):
        with patch.object(self.runner, "_v228_receipt_locked",
                          wraps=self.runner._v228_receipt_locked) as first:
            with patch.object(self.runner, "_v232_epoch_receipt_locked",
                              wraps=self.runner._v232_epoch_receipt_locked) as second:
                self.assertTrue(self.check())
                self.assertIs(first.call_args.args[0], second.call_args.args[0])


class DualLineageFenceV234Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = DualLineageWriterV233Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.old = self.fixture.args["expected_schema_digest"]
        with closing(sqlite3.connect(self.store.database)) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V230_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V234_FENCE_SQL:
                    target.execute(sql)
                self.new = hashlib.sha256(
                    self.runner._v223_storage_schema_manifest(target)).digest()

    def migrate(self, **changes):
        old = self.fixture.args
        args = dict(database=self.store.database, epoch_schema_digest=self.old,
                    successor_schema_digest=self.new, previous_schema_digest=old["previous_schema_digest"],
                    receipt_schema_digest=old["receipt_schema_digest"],
                    initial_registry=old["initial_registry"], initial_digest=old["initial_digest"],
                    initial_generation=old["initial_generation"],
                    expected_final_generation=old["previous_generation"],
                    expected_final_digest=old["previous_digest"],
                    expected_registry_id=old["expected_registry_id"],
                    governance_pins=old["expected_governance_digests"],
                    migration_generation=old["migration_generation"], migration_digest=old["migration_digest"],
                    epoch_generation=old["epoch_generation"], epoch_digest=old["epoch_digest"])
        return self.runner.migrate_dual_lineage_writer_fence(**dict(args, **changes))

    def advance(self, **changes):
        args = dict(self.fixture.args, expected_schema_digest=self.new,
                    epoch_schema_digest=self.old)
        return self.runner.advance_dual_lineage_fenced_checkpoint(**dict(args, **changes))

    def receipts(self):
        return (self.store.sql("SELECT * FROM pp_protocol_migration_v227"),
                self.store.sql("SELECT * FROM pp_epoch_receipt_v232"))

    def test_migration_and_advance_preserve_both_receipts(self):
        before = self.receipts()
        self.assertTrue(self.migrate())
        self.assertTrue(self.advance())
        self.assertEqual(self.store.head(), 3)
        self.assertEqual(self.receipts(), before)

    def test_old_dual_lineage_writer_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.fixture.advance(expected_schema_digest=self.new))
        self.assertEqual(self.store.head(), 2)

    def test_old_epoch_writer_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.fixture.fixture.fixture.advance(expected_schema_digest=self.new))

    def test_old_connection_capability_denied(self):
        import sqlite3
        from contextlib import closing
        self.assertTrue(self.migrate())
        with closing(sqlite3.connect(self.store.database)) as db:
            db.create_function("pp_v230_writer", 0, lambda: 1)
            with self.assertRaises(sqlite3.Error):
                db.execute("UPDATE pp_governance_checkpoint_v218 SET generation=9")
        self.assertEqual(self.store.head(), 2)

    def test_unmigrated_store_denies_new_writer(self):
        self.assertFalse(self.advance())

    def test_wrong_target_pin_rolls_back(self):
        before = self.receipts()
        self.assertFalse(self.migrate(successor_schema_digest=bytes(32)))
        self.assertEqual(self.receipts(), before)
        self.assertTrue(self.fixture.advance())

    def test_wrong_epoch_anchor_denies_migration(self):
        self.assertFalse(self.migrate(epoch_digest=bytes(32)))
        self.assertTrue(self.fixture.advance())

    def test_repeat_migration_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.migrate())

    def test_migration_postcheck_failure_rolls_back(self):
        with patch.object(self.runner, "_v232_epoch_receipt_locked", side_effect=[True, False]):
            self.assertFalse(self.migrate())
        self.assertTrue(self.fixture.advance())

    def test_writer_postcheck_failure_rolls_back(self):
        self.assertTrue(self.migrate())
        before = self.receipts()
        with patch.object(self.runner, "_v232_epoch_receipt_locked", side_effect=[True, False]):
            self.assertFalse(self.advance())
        self.assertEqual(self.store.head(), 2)
        self.assertEqual(self.receipts(), before)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(0,)])

    def test_wrong_historical_schema_pin_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.advance(epoch_schema_digest=bytes(32)))

    def test_concurrent_new_writers(self):
        from concurrent.futures import ThreadPoolExecutor
        self.assertTrue(self.migrate())
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.advance(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])


class SignedFenceSuccessionV235Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = DualLineageReaderV233Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.gov = self.fixture.fixture.gov
        self.args = dict(self.fixture.args)
        source_pin = self.args["expected_schema_digest"]
        with closing(sqlite3.connect(self.args["database"])) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V230_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V234_FENCE_SQL:
                    target.execute(sql)
                target_pin = hashlib.sha256(
                    self.runner._v223_storage_schema_manifest(target)).digest()
        self.assertTrue(self.runner.migrate_dual_lineage_writer_fence(
            self.args["database"], source_pin, target_pin,
            previous_schema_digest=self.args["previous_schema_digest"],
            receipt_schema_digest=self.args["receipt_schema_digest"],
            initial_registry=self.args["initial_registry"], initial_digest=self.args["initial_digest"],
            initial_generation=self.args["initial_generation"],
            expected_final_generation=self.args["expected_generation"],
            expected_final_digest=self.args["expected_registry_digest"],
            expected_registry_id=self.args["expected_registry_id"],
            governance_pins=self.args["governance_pins"],
            migration_generation=self.args["migration_generation"],
            migration_digest=self.args["migration_digest"],
            epoch_generation=self.args["epoch_generation"], epoch_digest=self.args["epoch_digest"]))
        self.args.update(epoch_schema_digest=source_pin, expected_schema_digest=target_pin,
                         fence_generation=self.args["expected_generation"],
                         fence_digest=self.args["expected_registry_digest"],
                         fence_keys=self.gov.public)
        self.args["fence_signatures"] = self.sign()

    def sign(self, **changes):
        args = dict(self.args, **changes)
        record = {"schema": "palaco-pp-dual-lineage-fence-v1",
                  "source_fence": 230, "target_fence": 234,
                  "registry_id": args["expected_registry_id"],
                  "generation": args["fence_generation"],
                  "checkpoint_sha256": args["fence_digest"].hex(),
                  "migration_generation": args["migration_generation"],
                  "migration_sha256": args["migration_digest"].hex(),
                  "epoch_generation": args["epoch_generation"],
                  "epoch_sha256": args["epoch_digest"].hex(),
                  "source_schema_sha256": args["epoch_schema_digest"].hex(),
                  "target_schema_sha256": args["expected_schema_digest"].hex(),
                  "governance_sha256": sorted(p.hex() for p in args["governance_pins"]),
                  "threshold": 2}
        message = b"PALACO-PP:DUAL-LINEAGE-FENCE:v1\x00" + self.gov.encode(record)
        return tuple(k.sign(message) for k in self.gov.keys)

    def check(self, **changes):
        return self.runner.verify_fence_succession_external_evidence(**dict(self.args, **changes))

    def test_valid_fence_and_evidence(self):
        self.assertIs(self.check(), True)

    def test_old_reader_denies_new_fence(self):
        self.assertFalse(self.fixture.check(expected_schema_digest=self.args["expected_schema_digest"]))

    def test_missing_signature_denied(self):
        self.assertFalse(self.check(fence_signatures=self.args["fence_signatures"][:1]))

    def test_either_invalid_signature_denied(self):
        a, b = self.args["fence_signatures"]
        self.assertFalse(self.check(fence_signatures=(bytes(64), b)))
        self.assertFalse(self.check(fence_signatures=(a, bytes(64))))

    def test_duplicate_governance_key_denied(self):
        self.assertFalse(self.check(fence_keys=(self.gov.public[0],) * 2))

    def test_source_schema_binding(self):
        self.assertFalse(self.check(epoch_schema_digest=bytes(32)))

    def test_target_schema_binding(self):
        self.assertFalse(self.check(expected_schema_digest=bytes(32)))

    def test_migration_digest_binding(self):
        self.assertFalse(self.check(migration_digest=bytes(32)))

    def test_epoch_digest_binding(self):
        self.assertFalse(self.check(epoch_digest=bytes(32)))

    def test_signed_wrong_fence_checkpoint_denied(self):
        changes = dict(fence_digest=bytes(32))
        self.assertFalse(self.check(**changes, fence_signatures=self.sign(**changes)))

    def test_signed_future_fence_denied(self):
        changes = dict(fence_generation=self.args["expected_generation"] + 1)
        self.assertFalse(self.check(**changes, fence_signatures=self.sign(**changes)))

    def test_signed_fence_before_epoch_denied(self):
        changes = dict(fence_generation=self.args["epoch_generation"] - 1)
        self.assertFalse(self.check(**changes, fence_signatures=self.sign(**changes)))

    def test_missing_fence_trigger_denied(self):
        self.fixture.fixture.sql("DROP TRIGGER pp_v234_head_update")
        self.assertFalse(self.check())

    def test_missing_epoch_receipt_denied(self):
        self.fixture.fixture.sql("DROP TRIGGER pp_v232_epoch_delete")
        self.fixture.fixture.sql("DELETE FROM pp_epoch_receipt_v232")
        self.assertFalse(self.check())

    def test_invalid_evidence_denied(self):
        self.assertFalse(self.check(signature=bytes(64)))


class AtomicFenceReceiptV236Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = DualLineageFenceV234Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.gov = self.store.fixture
        old = self.fixture.fixture.args
        with closing(sqlite3.connect(self.store.database)) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V230_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V234_FENCE_SQL + self.runner._V236_RECEIPT_SQL:
                    target.execute(sql)
                self.target = hashlib.sha256(
                    self.runner._v223_storage_schema_manifest(target)).digest()
        self.args = dict(database=self.store.database,
                         epoch_schema_digest=self.fixture.old,
                         successor_schema_digest=self.target,
                         previous_schema_digest=old["previous_schema_digest"],
                         receipt_schema_digest=old["receipt_schema_digest"],
                         initial_registry=old["initial_registry"], initial_digest=old["initial_digest"],
                         initial_generation=old["initial_generation"],
                         expected_final_generation=old["previous_generation"],
                         expected_final_digest=old["previous_digest"],
                         expected_registry_id=old["expected_registry_id"],
                         governance_pins=old["expected_governance_digests"],
                         migration_generation=old["migration_generation"],
                         migration_digest=old["migration_digest"],
                         epoch_generation=old["epoch_generation"], epoch_digest=old["epoch_digest"])
        self.signatures = self.sign()

    def sign(self, **changes):
        args = dict(self.args, **changes)
        record = {"schema": "palaco-pp-dual-lineage-fence-v1",
                  "source_fence": 230, "target_fence": 234,
                  "registry_id": args["expected_registry_id"],
                  "generation": args["expected_final_generation"],
                  "checkpoint_sha256": args["expected_final_digest"].hex(),
                  "migration_generation": args["migration_generation"],
                  "migration_sha256": args["migration_digest"].hex(),
                  "epoch_generation": args["epoch_generation"],
                  "epoch_sha256": args["epoch_digest"].hex(),
                  "source_schema_sha256": args["epoch_schema_digest"].hex(),
                  "target_schema_sha256": args["successor_schema_digest"].hex(),
                  "governance_sha256": sorted(p.hex() for p in args["governance_pins"]),
                  "threshold": 2}
        message = b"PALACO-PP:DUAL-LINEAGE-FENCE:v1\x00" + self.gov.encode(record)
        return tuple(k.sign(message) for k in self.gov.keys)

    def migrate(self, **changes):
        args = dict(self.args, fence_signatures=self.signatures, fence_keys=self.gov.public)
        return self.runner.migrate_with_signed_fence_receipt(**dict(args, **changes))

    def audit(self, **changes):
        args = dict(self.args)
        args["expected_schema_digest"] = args.pop("successor_schema_digest")
        args.update(fence_generation=args["expected_final_generation"],
                    fence_digest=args["expected_final_digest"])
        return self.runner.audit_triple_migration_lineage(**dict(args, **changes))

    def test_atomic_migration_and_triple_lineage(self):
        before = self.fixture.receipts()
        self.assertTrue(self.migrate())
        self.assertTrue(self.audit())
        self.assertEqual(self.fixture.receipts(), before)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_fence_receipt_v236"), [(1,)])

    def test_unmigrated_store_denied(self):
        self.assertFalse(self.audit())

    def test_invalid_quorum_preserves_source(self):
        before = self.fixture.receipts()
        self.assertFalse(self.migrate(fence_signatures=(bytes(64), self.signatures[1])))
        self.assertEqual(self.fixture.receipts(), before)
        self.assertTrue(self.fixture.fixture.advance())

    def test_signed_wrong_target_rolls_back(self):
        changes = dict(successor_schema_digest=bytes(32))
        self.assertFalse(self.migrate(**changes, fence_signatures=self.sign(**changes)))
        self.assertEqual(self.store.sql(
            "SELECT count(*) FROM sqlite_master WHERE name='pp_fence_receipt_v236'"), [(0,)])
        self.assertTrue(self.fixture.fixture.advance())

    def test_receipt_postcheck_failure_rolls_back(self):
        with patch.object(self.runner, "_v236_fence_receipt_locked", return_value=False):
            self.assertFalse(self.migrate())
        self.assertEqual(self.store.sql(
            "SELECT count(*) FROM sqlite_master WHERE name='pp_fence_receipt_v236'"), [(0,)])
        self.assertTrue(self.fixture.fixture.advance())

    def test_repeat_migration_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.migrate())
        self.assertTrue(self.audit())

    def test_receipt_mutation_and_deletion_blocked(self):
        import sqlite3
        self.assertTrue(self.migrate())
        for sql in ("UPDATE pp_fence_receipt_v236 SET generation=9",
                    "DELETE FROM pp_fence_receipt_v236"):
            with self.assertRaises(sqlite3.Error):
                self.store.sql(sql)
        self.assertTrue(self.audit())

    def test_wrong_expected_fence_digest_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.audit(fence_digest=bytes(32)))

    def test_wrong_expected_epoch_digest_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.audit(epoch_digest=bytes(32)))

    def test_missing_receipt_trigger_denied(self):
        self.assertTrue(self.migrate())
        self.store.sql("DROP TRIGGER pp_v236_fence_update")
        self.assertFalse(self.audit())

    def test_all_receipts_survive_valid_advancement(self):
        self.assertTrue(self.migrate())
        before = self.fixture.receipts()
        third = self.store.sql("SELECT * FROM pp_fence_receipt_v236")
        self.assertTrue(self.fixture.advance(expected_schema_digest=self.target))
        self.assertEqual(self.fixture.receipts(), before)
        self.assertEqual(self.store.sql("SELECT * FROM pp_fence_receipt_v236"), third)
        self.assertTrue(self.audit(expected_final_generation=3,
                                   expected_final_digest=self.store.args["successor_digest"]))

    def test_unsigned_fence_migration_not_sufficient(self):
        self.assertTrue(self.fixture.migrate())
        self.assertFalse(self.audit(expected_schema_digest=self.fixture.new))


class TripleLineageWriterV237Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = AtomicFenceReceiptV236Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.assertTrue(self.fixture.migrate())
        self.args = dict(self.fixture.fixture.fixture.args,
                         expected_schema_digest=self.fixture.target,
                         epoch_schema_digest=self.fixture.args["epoch_schema_digest"],
                         fence_generation=self.fixture.args["expected_final_generation"],
                         fence_digest=self.fixture.args["expected_final_digest"])

    def advance(self, **changes):
        return self.runner.advance_triple_lineage_governance_checkpoint(**dict(self.args, **changes))

    def receipts(self):
        return self.fixture.fixture.receipts() + (
            self.store.sql("SELECT * FROM pp_fence_receipt_v236"),)

    def test_valid_writer_preserves_all_receipts(self):
        before = self.receipts()
        self.assertTrue(self.advance())
        self.assertEqual(self.receipts(), before)
        self.assertTrue(self.fixture.audit(expected_final_generation=3,
                                          expected_final_digest=self.args["successor_digest"]))

    def test_wrong_fence_digest_denied(self):
        self.assertFalse(self.advance(fence_digest=bytes(32)))
        self.assertEqual(self.store.head(), 2)

    def test_future_fence_denied(self):
        self.assertFalse(self.advance(fence_generation=3))

    def test_fence_postcheck_rollback(self):
        before = self.receipts()
        with patch.object(self.runner, "_v236_fence_receipt_locked", side_effect=[True, False]):
            self.assertFalse(self.advance())
        self.assertEqual(self.store.head(), 2)
        self.assertEqual(self.receipts(), before)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(0,)])

    def test_epoch_postcheck_rollback(self):
        with patch.object(self.runner, "_v232_epoch_receipt_locked", side_effect=[True, False]):
            self.assertFalse(self.advance())
        self.assertEqual(self.store.head(), 2)

    def test_non_boolean_fence_verdict_denied(self):
        with patch.object(self.runner, "_v236_fence_receipt_locked", return_value=1):
            self.assertFalse(self.advance())

    def test_missing_fence_receipt_denied(self):
        self.store.sql("DROP TRIGGER pp_v236_fence_delete")
        self.store.sql("DELETE FROM pp_fence_receipt_v236")
        self.assertFalse(self.advance())

    def test_same_transaction_for_both_fence_checks(self):
        with patch.object(self.runner, "_v236_fence_receipt_locked",
                          wraps=self.runner._v236_fence_receipt_locked) as check:
            self.assertTrue(self.advance())
            self.assertEqual(check.call_count, 2)
            self.assertIs(check.call_args_list[0].args[0], check.call_args_list[1].args[0])

    def test_concurrent_writers(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.advance(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])


class TripleLineageReaderV237Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = DualLineageReaderV233Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.args = dict(self.fixture.args)
        source_pin = self.args["expected_schema_digest"]
        with closing(sqlite3.connect(self.args["database"])) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V230_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V234_FENCE_SQL + self.runner._V236_RECEIPT_SQL:
                    target.execute(sql)
                target_pin = hashlib.sha256(
                    self.runner._v223_storage_schema_manifest(target)).digest()
        gov = self.fixture.fixture.gov
        record = {"schema": "palaco-pp-dual-lineage-fence-v1",
                  "source_fence": 230, "target_fence": 234,
                  "registry_id": self.args["expected_registry_id"],
                  "generation": self.args["expected_generation"],
                  "checkpoint_sha256": self.args["expected_registry_digest"].hex(),
                  "migration_generation": self.args["migration_generation"],
                  "migration_sha256": self.args["migration_digest"].hex(),
                  "epoch_generation": self.args["epoch_generation"],
                  "epoch_sha256": self.args["epoch_digest"].hex(),
                  "source_schema_sha256": source_pin.hex(),
                  "target_schema_sha256": target_pin.hex(),
                  "governance_sha256": sorted(p.hex() for p in self.args["governance_pins"]),
                  "threshold": 2}
        message = b"PALACO-PP:DUAL-LINEAGE-FENCE:v1\x00" + gov.encode(record)
        self.assertTrue(self.runner.migrate_with_signed_fence_receipt(
            self.args["database"], source_pin, target_pin,
            previous_schema_digest=self.args["previous_schema_digest"],
            receipt_schema_digest=self.args["receipt_schema_digest"],
            initial_registry=self.args["initial_registry"], initial_digest=self.args["initial_digest"],
            initial_generation=self.args["initial_generation"],
            expected_final_generation=self.args["expected_generation"],
            expected_final_digest=self.args["expected_registry_digest"],
            expected_registry_id=self.args["expected_registry_id"],
            governance_pins=self.args["governance_pins"],
            migration_generation=self.args["migration_generation"],
            migration_digest=self.args["migration_digest"],
            epoch_generation=self.args["epoch_generation"], epoch_digest=self.args["epoch_digest"],
            fence_signatures=tuple(k.sign(message) for k in gov.keys), fence_keys=gov.public))
        self.args.update(epoch_schema_digest=source_pin, expected_schema_digest=target_pin,
                         fence_generation=self.args["expected_generation"],
                         fence_digest=self.args["expected_registry_digest"])

    def check(self, **changes):
        return self.runner.verify_triple_lineage_external_evidence(**dict(self.args, **changes))

    def test_valid_triple_lineage_evidence(self):
        self.assertIs(self.check(), True)

    def test_wrong_fence_anchor(self):
        self.assertFalse(self.check(fence_digest=bytes(32)))

    def test_wrong_epoch_anchor(self):
        self.assertFalse(self.check(epoch_digest=bytes(32)))

    def test_fence_failure_precedes_evidence(self):
        with patch.object(self.runner, "_v236_fence_receipt_locked", return_value=False):
            with patch.object(self.runner, "verify_registered_external_evidence") as verify:
                self.assertFalse(self.check())
                verify.assert_not_called()

    def test_invalid_evidence(self):
        self.assertFalse(self.check(signature=bytes(64)))

    def test_shared_snapshot(self):
        with patch.object(self.runner, "_v228_receipt_locked",
                          wraps=self.runner._v228_receipt_locked) as first:
            with patch.object(self.runner, "_v236_fence_receipt_locked",
                              wraps=self.runner._v236_fence_receipt_locked) as third:
                self.assertTrue(self.check())
                self.assertIs(first.call_args.args[0], third.call_args.args[0])


class TripleLineageFenceV238Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = TripleLineageWriterV237Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.old = self.fixture.args["expected_schema_digest"]
        with closing(sqlite3.connect(self.store.database)) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V234_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V238_FENCE_SQL:
                    target.execute(sql)
                self.new = hashlib.sha256(
                    self.runner._v223_storage_schema_manifest(target)).digest()

    def migrate(self, **changes):
        old = self.fixture.args
        args = dict(database=self.store.database, fence_schema_digest=self.old,
                    successor_schema_digest=self.new, previous_schema_digest=old["previous_schema_digest"],
                    receipt_schema_digest=old["receipt_schema_digest"], epoch_schema_digest=old["epoch_schema_digest"],
                    initial_registry=old["initial_registry"], initial_digest=old["initial_digest"],
                    initial_generation=old["initial_generation"], expected_final_generation=old["previous_generation"],
                    expected_final_digest=old["previous_digest"], expected_registry_id=old["expected_registry_id"],
                    governance_pins=old["expected_governance_digests"],
                    migration_generation=old["migration_generation"], migration_digest=old["migration_digest"],
                    epoch_generation=old["epoch_generation"], epoch_digest=old["epoch_digest"],
                    fence_generation=old["fence_generation"], fence_digest=old["fence_digest"])
        return self.runner.migrate_triple_lineage_writer_fence(**dict(args, **changes))

    def advance(self, **changes):
        args = dict(self.fixture.args, expected_schema_digest=self.new, fence_schema_digest=self.old)
        return self.runner.advance_triple_lineage_fenced_checkpoint(**dict(args, **changes))

    def test_migration_and_advance_preserve_all_receipts(self):
        before = self.fixture.receipts()
        self.assertTrue(self.migrate())
        self.assertTrue(self.advance())
        self.assertEqual(self.store.head(), 3)
        self.assertEqual(self.fixture.receipts(), before)

    def test_old_triple_lineage_writer_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.fixture.advance(expected_schema_digest=self.new))
        self.assertEqual(self.store.head(), 2)

    def test_old_dual_lineage_writer_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.fixture.fixture.fixture.advance(expected_schema_digest=self.new))

    def test_old_connection_capability_denied(self):
        import sqlite3
        from contextlib import closing
        self.assertTrue(self.migrate())
        with closing(sqlite3.connect(self.store.database)) as db:
            db.create_function("pp_v234_writer", 0, lambda: 1)
            with self.assertRaises(sqlite3.Error):
                db.execute("UPDATE pp_governance_checkpoint_v218 SET generation=9")
        self.assertEqual(self.store.head(), 2)

    def test_unmigrated_store_denies_new_writer(self):
        self.assertFalse(self.advance())

    def test_bad_target_pin_rolls_back(self):
        before = self.fixture.receipts()
        self.assertFalse(self.migrate(successor_schema_digest=bytes(32)))
        self.assertEqual(self.fixture.receipts(), before)
        self.assertTrue(self.fixture.advance())

    def test_bad_fence_anchor_denies_migration(self):
        self.assertFalse(self.migrate(fence_digest=bytes(32)))
        self.assertTrue(self.fixture.advance())

    def test_repeat_migration_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.migrate())

    def test_migration_postcheck_failure_rolls_back(self):
        with patch.object(self.runner, "_v236_fence_receipt_locked", side_effect=[True, False]):
            self.assertFalse(self.migrate())
        self.assertTrue(self.fixture.advance())

    def test_writer_postcheck_failure_rolls_back(self):
        self.assertTrue(self.migrate())
        before = self.fixture.receipts()
        with patch.object(self.runner, "_v236_fence_receipt_locked", side_effect=[True, False]):
            self.assertFalse(self.advance())
        self.assertEqual(self.store.head(), 2)
        self.assertEqual(self.fixture.receipts(), before)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(0,)])

    def test_wrong_historical_schema_pin_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.advance(fence_schema_digest=bytes(32)))

    def test_concurrent_new_writers(self):
        from concurrent.futures import ThreadPoolExecutor
        self.assertTrue(self.migrate())
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.advance(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])


class SignedTripleFenceSuccessionV239Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = TripleLineageReaderV237Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.gov = self.fixture.fixture.fixture.gov
        self.args = dict(self.fixture.args)
        source_pin = self.args["expected_schema_digest"]
        with closing(sqlite3.connect(self.args["database"])) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V234_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V238_FENCE_SQL:
                    target.execute(sql)
                target_pin = hashlib.sha256(
                    self.runner._v223_storage_schema_manifest(target)).digest()
        self.assertTrue(self.runner.migrate_triple_lineage_writer_fence(
            self.args["database"], source_pin, target_pin,
            previous_schema_digest=self.args["previous_schema_digest"],
            receipt_schema_digest=self.args["receipt_schema_digest"],
            epoch_schema_digest=self.args["epoch_schema_digest"],
            initial_registry=self.args["initial_registry"], initial_digest=self.args["initial_digest"],
            initial_generation=self.args["initial_generation"],
            expected_final_generation=self.args["expected_generation"],
            expected_final_digest=self.args["expected_registry_digest"],
            expected_registry_id=self.args["expected_registry_id"],
            governance_pins=self.args["governance_pins"],
            migration_generation=self.args["migration_generation"],
            migration_digest=self.args["migration_digest"],
            epoch_generation=self.args["epoch_generation"], epoch_digest=self.args["epoch_digest"],
            fence_generation=self.args["fence_generation"], fence_digest=self.args["fence_digest"]))
        self.args.update(fence_schema_digest=source_pin, expected_schema_digest=target_pin,
                         succession_generation=self.args["expected_generation"],
                         succession_digest=self.args["expected_registry_digest"],
                         succession_keys=self.gov.public)
        self.args["succession_signatures"] = self.sign()

    def sign(self, **changes):
        args = dict(self.args, **changes)
        record = {"schema": "palaco-pp-triple-lineage-fence-v1",
                  "source_fence": 234, "target_fence": 238,
                  "registry_id": args["expected_registry_id"],
                  "generation": args["succession_generation"],
                  "checkpoint_sha256": args["succession_digest"].hex(),
                  "migration_generation": args["migration_generation"],
                  "migration_sha256": args["migration_digest"].hex(),
                  "epoch_generation": args["epoch_generation"],
                  "epoch_sha256": args["epoch_digest"].hex(),
                  "fence_generation": args["fence_generation"],
                  "fence_sha256": args["fence_digest"].hex(),
                  "source_schema_sha256": args["fence_schema_digest"].hex(),
                  "target_schema_sha256": args["expected_schema_digest"].hex(),
                  "governance_sha256": sorted(p.hex() for p in args["governance_pins"]),
                  "threshold": 2}
        message = b"PALACO-PP:TRIPLE-LINEAGE-FENCE:v1\x00" + self.gov.encode(record)
        return tuple(k.sign(message) for k in self.gov.keys)

    def check(self, **changes):
        return self.runner.verify_triple_fence_succession_external_evidence(**dict(self.args, **changes))

    def test_valid_succession_and_evidence(self):
        self.assertIs(self.check(), True)

    def test_old_reader_denies_new_fence(self):
        self.assertFalse(self.fixture.check(expected_schema_digest=self.args["expected_schema_digest"]))

    def test_missing_signature_denied(self):
        self.assertFalse(self.check(succession_signatures=self.args["succession_signatures"][:1]))

    def test_either_invalid_signature_denied(self):
        a, b = self.args["succession_signatures"]
        self.assertFalse(self.check(succession_signatures=(bytes(64), b)))
        self.assertFalse(self.check(succession_signatures=(a, bytes(64))))

    def test_duplicate_governance_key_denied(self):
        self.assertFalse(self.check(succession_keys=(self.gov.public[0],) * 2))

    def test_source_schema_binding(self):
        self.assertFalse(self.check(fence_schema_digest=bytes(32)))

    def test_target_schema_binding(self):
        self.assertFalse(self.check(expected_schema_digest=bytes(32)))

    def test_migration_digest_binding(self):
        self.assertFalse(self.check(migration_digest=bytes(32)))

    def test_epoch_digest_binding(self):
        self.assertFalse(self.check(epoch_digest=bytes(32)))

    def test_fence_digest_binding(self):
        self.assertFalse(self.check(fence_digest=bytes(32)))

    def test_signed_wrong_succession_checkpoint_denied(self):
        changes = dict(succession_digest=bytes(32))
        self.assertFalse(self.check(**changes, succession_signatures=self.sign(**changes)))

    def test_signed_future_succession_denied(self):
        changes = dict(succession_generation=self.args["expected_generation"] + 1)
        self.assertFalse(self.check(**changes, succession_signatures=self.sign(**changes)))

    def test_signed_succession_before_fence_denied(self):
        changes = dict(succession_generation=self.args["fence_generation"] - 1)
        self.assertFalse(self.check(**changes, succession_signatures=self.sign(**changes)))

    def test_missing_third_receipt_denied(self):
        with patch.object(self.runner, "_v236_fence_receipt_locked", return_value=False):
            self.assertFalse(self.check())

    def test_invalid_evidence_denied(self):
        self.assertFalse(self.check(signature=bytes(64)))

    def test_failed_succession_precedes_evidence(self):
        with patch.object(self.runner, "verify_registered_external_evidence") as verify:
            self.assertFalse(self.check(succession_signatures=(bytes(64), bytes(64))))
            verify.assert_not_called()


class AtomicSuccessionReceiptV240Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = TripleLineageFenceV238Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.gov = self.store.fixture
        old = self.fixture.fixture.args
        with closing(sqlite3.connect(self.store.database)) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V234_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V238_FENCE_SQL + self.runner._V240_RECEIPT_SQL:
                    target.execute(sql)
                self.target = hashlib.sha256(
                    self.runner._v223_storage_schema_manifest(target)).digest()
        self.args = dict(database=self.store.database,
                         fence_schema_digest=self.fixture.old,
                         successor_schema_digest=self.target,
                         previous_schema_digest=old["previous_schema_digest"],
                         receipt_schema_digest=old["receipt_schema_digest"],
                         epoch_schema_digest=old["epoch_schema_digest"],
                         initial_registry=old["initial_registry"], initial_digest=old["initial_digest"],
                         initial_generation=old["initial_generation"],
                         expected_final_generation=old["previous_generation"],
                         expected_final_digest=old["previous_digest"],
                         expected_registry_id=old["expected_registry_id"],
                         governance_pins=old["expected_governance_digests"],
                         migration_generation=old["migration_generation"],
                         migration_digest=old["migration_digest"],
                         epoch_generation=old["epoch_generation"], epoch_digest=old["epoch_digest"],
                         fence_generation=old["fence_generation"], fence_digest=old["fence_digest"])
        self.signatures = self.sign()

    def sign(self, **changes):
        args = dict(self.args, **changes)
        record = {"schema": "palaco-pp-triple-lineage-fence-v1",
                  "source_fence": 234, "target_fence": 238,
                  "registry_id": args["expected_registry_id"],
                  "generation": args["expected_final_generation"],
                  "checkpoint_sha256": args["expected_final_digest"].hex(),
                  "migration_generation": args["migration_generation"],
                  "migration_sha256": args["migration_digest"].hex(),
                  "epoch_generation": args["epoch_generation"],
                  "epoch_sha256": args["epoch_digest"].hex(),
                  "fence_generation": args["fence_generation"],
                  "fence_sha256": args["fence_digest"].hex(),
                  "source_schema_sha256": args["fence_schema_digest"].hex(),
                  "target_schema_sha256": args["successor_schema_digest"].hex(),
                  "governance_sha256": sorted(p.hex() for p in args["governance_pins"]),
                  "threshold": 2}
        message = b"PALACO-PP:TRIPLE-LINEAGE-FENCE:v1\x00" + self.gov.encode(record)
        return tuple(k.sign(message) for k in self.gov.keys)

    def migrate(self, **changes):
        args = dict(self.args, succession_signatures=self.signatures, succession_keys=self.gov.public)
        return self.runner.migrate_with_signed_succession_receipt(**dict(args, **changes))

    def audit(self, **changes):
        args = dict(self.args)
        args["expected_schema_digest"] = args.pop("successor_schema_digest")
        args.update(succession_generation=args["expected_final_generation"],
                    succession_digest=args["expected_final_digest"])
        return self.runner.audit_quadruple_migration_lineage(**dict(args, **changes))

    def test_atomic_migration_and_quadruple_lineage(self):
        before = self.fixture.fixture.receipts()
        self.assertTrue(self.migrate())
        self.assertTrue(self.audit())
        self.assertEqual(self.fixture.fixture.receipts(), before)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_succession_receipt_v240"), [(1,)])

    def test_unmigrated_store_denied(self):
        self.assertFalse(self.audit())

    def test_invalid_quorum_preserves_source(self):
        before = self.fixture.fixture.receipts()
        self.assertFalse(self.migrate(succession_signatures=(bytes(64), self.signatures[1])))
        self.assertEqual(self.fixture.fixture.receipts(), before)
        self.assertTrue(self.fixture.fixture.advance())

    def test_signed_wrong_target_rolls_back(self):
        changes = dict(successor_schema_digest=bytes(32))
        self.assertFalse(self.migrate(**changes, succession_signatures=self.sign(**changes)))
        self.assertEqual(self.store.sql(
            "SELECT count(*) FROM sqlite_master WHERE name='pp_succession_receipt_v240'"), [(0,)])
        self.assertTrue(self.fixture.fixture.advance())

    def test_receipt_postcheck_failure_rolls_back(self):
        with patch.object(self.runner, "_v240_succession_receipt_locked", return_value=False):
            self.assertFalse(self.migrate())
        self.assertEqual(self.store.sql(
            "SELECT count(*) FROM sqlite_master WHERE name='pp_succession_receipt_v240'"), [(0,)])
        self.assertTrue(self.fixture.fixture.advance())

    def test_repeat_migration_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.migrate())
        self.assertTrue(self.audit())

    def test_receipt_mutation_and_deletion_blocked(self):
        import sqlite3
        self.assertTrue(self.migrate())
        for sql in ("UPDATE pp_succession_receipt_v240 SET generation=9",
                    "DELETE FROM pp_succession_receipt_v240"):
            with self.assertRaises(sqlite3.Error):
                self.store.sql(sql)
        self.assertTrue(self.audit())

    def test_wrong_expected_succession_digest_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.audit(succession_digest=bytes(32)))

    def test_wrong_expected_fence_digest_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.audit(fence_digest=bytes(32)))

    def test_missing_receipt_trigger_denied(self):
        self.assertTrue(self.migrate())
        self.store.sql("DROP TRIGGER pp_v240_succession_update")
        self.assertFalse(self.audit())

    def test_all_receipts_survive_valid_advancement(self):
        self.assertTrue(self.migrate())
        before = self.fixture.fixture.receipts()
        fourth = self.store.sql("SELECT * FROM pp_succession_receipt_v240")
        self.assertTrue(self.fixture.advance(expected_schema_digest=self.target))
        self.assertEqual(self.fixture.fixture.receipts(), before)
        self.assertEqual(self.store.sql("SELECT * FROM pp_succession_receipt_v240"), fourth)
        self.assertTrue(self.audit(expected_final_generation=3,
                                   expected_final_digest=self.store.args["successor_digest"]))

    def test_unsigned_succession_migration_not_sufficient(self):
        self.assertTrue(self.fixture.migrate())
        self.assertFalse(self.audit(expected_schema_digest=self.fixture.new))


class QuadrupleLineageWriterV241Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = AtomicSuccessionReceiptV240Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.assertTrue(self.fixture.migrate())
        self.args = dict(self.fixture.fixture.fixture.args,
                         expected_schema_digest=self.fixture.target,
                         fence_schema_digest=self.fixture.args["fence_schema_digest"],
                         succession_generation=self.fixture.args["expected_final_generation"],
                         succession_digest=self.fixture.args["expected_final_digest"])

    def advance(self, **changes):
        return self.runner.advance_quadruple_lineage_governance_checkpoint(**dict(self.args, **changes))

    def receipts(self):
        return self.fixture.fixture.fixture.receipts() + (
            self.store.sql("SELECT * FROM pp_succession_receipt_v240"),)

    def test_valid_writer_preserves_all_receipts(self):
        before = self.receipts()
        self.assertTrue(self.advance())
        self.assertEqual(self.receipts(), before)
        self.assertTrue(self.fixture.audit(expected_final_generation=3,
                                          expected_final_digest=self.args["successor_digest"]))

    def test_wrong_succession_digest_denied(self):
        self.assertFalse(self.advance(succession_digest=bytes(32)))
        self.assertEqual(self.store.head(), 2)

    def test_future_succession_denied(self):
        self.assertFalse(self.advance(succession_generation=3))

    def test_succession_postcheck_rollback(self):
        before = self.receipts()
        with patch.object(self.runner, "_v240_succession_receipt_locked", side_effect=[True, False]):
            self.assertFalse(self.advance())
        self.assertEqual(self.store.head(), 2)
        self.assertEqual(self.receipts(), before)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(0,)])

    def test_epoch_postcheck_rollback(self):
        with patch.object(self.runner, "_v232_epoch_receipt_locked", side_effect=[True, False]):
            self.assertFalse(self.advance())
        self.assertEqual(self.store.head(), 2)

    def test_non_boolean_succession_verdict_denied(self):
        with patch.object(self.runner, "_v240_succession_receipt_locked", return_value=1):
            self.assertFalse(self.advance())

    def test_missing_succession_receipt_denied(self):
        self.store.sql("DROP TRIGGER pp_v240_succession_delete")
        self.store.sql("DELETE FROM pp_succession_receipt_v240")
        self.assertFalse(self.advance())

    def test_same_transaction_for_both_succession_checks(self):
        with patch.object(self.runner, "_v240_succession_receipt_locked",
                          wraps=self.runner._v240_succession_receipt_locked) as check:
            self.assertTrue(self.advance())
            self.assertEqual(check.call_count, 2)
            self.assertIs(check.call_args_list[0].args[0], check.call_args_list[1].args[0])

    def test_concurrent_writers(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.advance(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])


class QuadrupleLineageReaderV241Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = TripleLineageReaderV237Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.gov = self.fixture.fixture.fixture.gov
        self.args = dict(self.fixture.args)
        source_pin = self.args["expected_schema_digest"]
        with closing(sqlite3.connect(self.args["database"])) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V234_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V238_FENCE_SQL + self.runner._V240_RECEIPT_SQL:
                    target.execute(sql)
                target_pin = hashlib.sha256(
                    self.runner._v223_storage_schema_manifest(target)).digest()
        self.args.update(fence_schema_digest=source_pin, expected_schema_digest=target_pin,
                         succession_generation=self.args["expected_generation"],
                         succession_digest=self.args["expected_registry_digest"])
        signatures = self.sign()
        self.assertTrue(self.runner.migrate_with_signed_succession_receipt(
            self.args["database"], source_pin, target_pin,
            previous_schema_digest=self.args["previous_schema_digest"],
            receipt_schema_digest=self.args["receipt_schema_digest"],
            epoch_schema_digest=self.args["epoch_schema_digest"],
            initial_registry=self.args["initial_registry"], initial_digest=self.args["initial_digest"],
            initial_generation=self.args["initial_generation"],
            expected_final_generation=self.args["expected_generation"],
            expected_final_digest=self.args["expected_registry_digest"],
            expected_registry_id=self.args["expected_registry_id"],
            governance_pins=self.args["governance_pins"],
            migration_generation=self.args["migration_generation"],
            migration_digest=self.args["migration_digest"],
            epoch_generation=self.args["epoch_generation"], epoch_digest=self.args["epoch_digest"],
            fence_generation=self.args["fence_generation"], fence_digest=self.args["fence_digest"],
            succession_signatures=signatures, succession_keys=self.gov.public))

    def sign(self, **changes):
        args = dict(self.args, **changes)
        record = {"schema": "palaco-pp-triple-lineage-fence-v1",
                  "source_fence": 234, "target_fence": 238,
                  "registry_id": args["expected_registry_id"],
                  "generation": args["succession_generation"],
                  "checkpoint_sha256": args["succession_digest"].hex(),
                  "migration_generation": args["migration_generation"],
                  "migration_sha256": args["migration_digest"].hex(),
                  "epoch_generation": args["epoch_generation"],
                  "epoch_sha256": args["epoch_digest"].hex(),
                  "fence_generation": args["fence_generation"],
                  "fence_sha256": args["fence_digest"].hex(),
                  "source_schema_sha256": args["fence_schema_digest"].hex(),
                  "target_schema_sha256": args["expected_schema_digest"].hex(),
                  "governance_sha256": sorted(p.hex() for p in args["governance_pins"]),
                  "threshold": 2}
        message = b"PALACO-PP:TRIPLE-LINEAGE-FENCE:v1\x00" + self.gov.encode(record)
        return tuple(k.sign(message) for k in self.gov.keys)

    def check(self, **changes):
        return self.runner.verify_quadruple_lineage_external_evidence(**dict(self.args, **changes))

    def test_valid_quadruple_lineage_evidence(self):
        self.assertIs(self.check(), True)

    def test_wrong_succession_anchor(self):
        self.assertFalse(self.check(succession_digest=bytes(32)))

    def test_wrong_fence_anchor(self):
        self.assertFalse(self.check(fence_digest=bytes(32)))

    def test_succession_failure_precedes_evidence(self):
        with patch.object(self.runner, "_v240_succession_receipt_locked", return_value=False):
            with patch.object(self.runner, "verify_registered_external_evidence") as verify:
                self.assertFalse(self.check())
                verify.assert_not_called()

    def test_invalid_evidence(self):
        self.assertFalse(self.check(signature=bytes(64)))

    def test_shared_snapshot(self):
        with patch.object(self.runner, "_v228_receipt_locked",
                          wraps=self.runner._v228_receipt_locked) as first:
            with patch.object(self.runner, "_v240_succession_receipt_locked",
                              wraps=self.runner._v240_succession_receipt_locked) as fourth:
                self.assertTrue(self.check())
                self.assertIs(first.call_args.args[0], fourth.call_args.args[0])


class QuadrupleLineageFenceV242Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = QuadrupleLineageWriterV241Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.old = self.fixture.args["expected_schema_digest"]
        with closing(sqlite3.connect(self.store.database)) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V238_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V242_FENCE_SQL:
                    target.execute(sql)
                self.new = hashlib.sha256(
                    self.runner._v223_storage_schema_manifest(target)).digest()

    def migrate(self, **changes):
        old = self.fixture.args
        args = dict(database=self.store.database, succession_schema_digest=self.old,
                    successor_schema_digest=self.new, previous_schema_digest=old["previous_schema_digest"],
                    receipt_schema_digest=old["receipt_schema_digest"], epoch_schema_digest=old["epoch_schema_digest"],
                    fence_schema_digest=old["fence_schema_digest"],
                    initial_registry=old["initial_registry"], initial_digest=old["initial_digest"],
                    initial_generation=old["initial_generation"], expected_final_generation=old["previous_generation"],
                    expected_final_digest=old["previous_digest"], expected_registry_id=old["expected_registry_id"],
                    governance_pins=old["expected_governance_digests"],
                    migration_generation=old["migration_generation"], migration_digest=old["migration_digest"],
                    epoch_generation=old["epoch_generation"], epoch_digest=old["epoch_digest"],
                    fence_generation=old["fence_generation"], fence_digest=old["fence_digest"],
                    succession_generation=old["succession_generation"], succession_digest=old["succession_digest"])
        return self.runner.migrate_quadruple_lineage_writer_fence(**dict(args, **changes))

    def advance(self, **changes):
        args = dict(self.fixture.args, expected_schema_digest=self.new, succession_schema_digest=self.old)
        return self.runner.advance_quadruple_lineage_fenced_checkpoint(**dict(args, **changes))

    def test_migration_and_advance_preserve_all_receipts(self):
        before = self.fixture.receipts()
        self.assertTrue(self.migrate())
        self.assertTrue(self.advance())
        self.assertEqual(self.store.head(), 3)
        self.assertEqual(self.fixture.receipts(), before)

    def test_old_quadruple_lineage_writer_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.fixture.advance(expected_schema_digest=self.new))
        self.assertEqual(self.store.head(), 2)

    def test_old_triple_lineage_writer_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.fixture.fixture.fixture.advance(expected_schema_digest=self.new))

    def test_old_connection_capability_denied(self):
        import sqlite3
        from contextlib import closing
        self.assertTrue(self.migrate())
        with closing(sqlite3.connect(self.store.database)) as db:
            db.create_function("pp_v238_writer", 0, lambda: 1)
            with self.assertRaises(sqlite3.Error):
                db.execute("UPDATE pp_governance_checkpoint_v218 SET generation=9")
        self.assertEqual(self.store.head(), 2)

    def test_unmigrated_store_denies_new_writer(self):
        self.assertFalse(self.advance())

    def test_bad_target_pin_rolls_back(self):
        before = self.fixture.receipts()
        self.assertFalse(self.migrate(successor_schema_digest=bytes(32)))
        self.assertEqual(self.fixture.receipts(), before)
        self.assertTrue(self.fixture.advance())

    def test_bad_succession_anchor_denies_migration(self):
        self.assertFalse(self.migrate(succession_digest=bytes(32)))
        self.assertTrue(self.fixture.advance())

    def test_repeat_migration_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.migrate())

    def test_migration_postcheck_failure_rolls_back(self):
        with patch.object(self.runner, "_v240_succession_receipt_locked", side_effect=[True, False]):
            self.assertFalse(self.migrate())
        self.assertTrue(self.fixture.advance())

    def test_writer_postcheck_failure_rolls_back(self):
        self.assertTrue(self.migrate())
        before = self.fixture.receipts()
        with patch.object(self.runner, "_v240_succession_receipt_locked", side_effect=[True, False]):
            self.assertFalse(self.advance())
        self.assertEqual(self.store.head(), 2)
        self.assertEqual(self.fixture.receipts(), before)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(0,)])

    def test_wrong_historical_schema_pin_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.advance(succession_schema_digest=bytes(32)))

    def test_concurrent_new_writers(self):
        from concurrent.futures import ThreadPoolExecutor
        self.assertTrue(self.migrate())
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.advance(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])



class FifthLineageReceiptV244Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = QuadrupleLineageWriterV241Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.old = self.fixture.args["expected_schema_digest"]
        self.gov = self.store.fixture
        with closing(sqlite3.connect(self.store.database)) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V238_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V242_FENCE_SQL:
                    target.execute(sql)
                for sql in ["CREATE TABLE pp_fifth_receipt_v244 (singleton INTEGER PRIMARY KEY CHECK(singleton=1), statement BLOB NOT NULL, key1 BLOB NOT NULL, key2 BLOB NOT NULL, signature1 BLOB NOT NULL, signature2 BLOB NOT NULL)","CREATE TRIGGER pp_fifth_v244_no_update BEFORE UPDATE ON pp_fifth_receipt_v244 BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END","CREATE TRIGGER pp_fifth_v244_no_delete BEFORE DELETE ON pp_fifth_receipt_v244 BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END"]:
                    target.execute(sql)
                self.new = hashlib.sha256(self.runner._v247_storage_schema_manifest(target)).digest()

    def migration_args(self):
        old = self.fixture.args
        args = dict(database=self.store.database, succession_schema_digest=self.old,
                    successor_schema_digest=self.new, previous_schema_digest=old["previous_schema_digest"],
                    receipt_schema_digest=old["receipt_schema_digest"], epoch_schema_digest=old["epoch_schema_digest"],
                    fence_schema_digest=old["fence_schema_digest"],
                    initial_registry=old["initial_registry"], initial_digest=old["initial_digest"],
                    initial_generation=old["initial_generation"], expected_final_generation=old["previous_generation"],
                    expected_final_digest=old["previous_digest"], expected_registry_id=old["expected_registry_id"],
                    governance_pins=old["expected_governance_digests"],
                    migration_generation=old["migration_generation"], migration_digest=old["migration_digest"],
                    epoch_generation=old["epoch_generation"], epoch_digest=old["epoch_digest"],
                    fence_generation=old["fence_generation"], fence_digest=old["fence_digest"],
                    succession_generation=old["succession_generation"], succession_digest=old["succession_digest"])
        return args


    def migrate(self, **changes):
        from pp_v243_signed_fence import succession_message
        a = dict(self.migration_args(), **changes)
        message = succession_message(a["expected_registry_id"], a["expected_final_generation"],
            a["expected_final_digest"], a["succession_schema_digest"], a["successor_schema_digest"],
            tuple((a[n+"_generation"], a[n+"_digest"]) for n in ("migration","epoch","fence","succession")),
            a["governance_pins"])
        a.setdefault("fifth_keys", self.gov.public)
        a.setdefault("fifth_signatures", tuple(k.sign(message) for k in self.gov.keys))
        return self.runner.migrate_with_signed_fifth_lineage_receipt(**a)

    def exists(self):
        return self.store.sql("SELECT name FROM sqlite_schema WHERE name='pp_fifth_receipt_v244'")

    def test_atomic_persistence(self):
        before = self.fixture.receipts()
        self.assertTrue(self.migrate())
        self.assertEqual(self.fixture.receipts(), before)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_fifth_receipt_v244"), [(1,)])

    def test_bad_signature_no_receipt(self):
        self.assertFalse(self.migrate(fifth_signatures=(bytes(64), bytes(64))))
        self.assertEqual(self.exists(), [])
        self.assertTrue(self.fixture.advance())

    def test_wrong_schema_pin_rolls_back(self):
        self.assertFalse(self.migrate(successor_schema_digest=bytes(32)))
        self.assertEqual(self.exists(), [])
        self.assertTrue(self.fixture.advance())

    def test_postcheck_failure_rolls_back(self):
        before = self.fixture.receipts()
        with patch.object(self.runner, "_v240_succession_receipt_locked", side_effect=[True, False]):
            self.assertFalse(self.migrate())
        self.assertEqual(self.exists(), [])
        self.assertEqual(self.fixture.receipts(), before)
        self.assertTrue(self.fixture.advance())

    def test_repeat_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.migrate())

    def test_concurrent_migration(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.migrate(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])



class QuintupleLineageWriterV245Tests(unittest.TestCase):
    setUp = FifthLineageReceiptV244Tests.setUp
    migration_args = FifthLineageReceiptV244Tests.migration_args
    migrate = FifthLineageReceiptV244Tests.migrate

    def advance_fifth(self, **changes):
        a = dict(self.fixture.args, expected_schema_digest=self.new,
                 succession_schema_digest=self.old,
                 fifth_schema_digest=self.new,
                 fifth_generation=self.fixture.args["previous_generation"],
                 fifth_digest=self.fixture.args["previous_digest"])
        return self.runner.advance_quintuple_lineage_fenced_checkpoint(**dict(a, **changes))

    def test_fifth_writer_preserves_all_receipts(self):
        self.assertTrue(self.migrate())
        before = self.fixture.receipts()
        fifth = self.store.sql("SELECT * FROM pp_fifth_receipt_v244")
        self.assertTrue(self.advance_fifth())
        self.assertEqual(self.fixture.receipts(), before)
        self.assertEqual(self.store.sql("SELECT * FROM pp_fifth_receipt_v244"), fifth)

    def test_wrong_fifth_digest_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.advance_fifth(fifth_digest=bytes(32)))
        self.assertEqual(self.store.head(), 2)

    def test_future_fifth_generation_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.advance_fifth(fifth_generation=3))
        self.assertEqual(self.store.head(), 2)

    def test_wrong_fifth_schema_denied(self):
        self.assertTrue(self.migrate())
        self.assertFalse(self.advance_fifth(fifth_schema_digest=bytes(32)))

    def test_fifth_postcheck_rollback(self):
        self.assertTrue(self.migrate())
        before = self.fixture.receipts()
        with patch.object(self.runner, "_v245_fifth_receipt_locked",
                          side_effect=[self.store.sql("SELECT * FROM pp_fifth_receipt_v244")[0], None]):
            self.assertFalse(self.advance_fifth())
        self.assertEqual(self.store.head(), 2)
        self.assertEqual(self.fixture.receipts(), before)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(0,)])

    def test_concurrent_fifth_writers(self):
        from concurrent.futures import ThreadPoolExecutor
        self.assertTrue(self.migrate())
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.advance_fifth(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])



class LegacyWriterGuardV246Tests(unittest.TestCase):
    setUp = FifthLineageReceiptV244Tests.setUp
    migration_args = FifthLineageReceiptV244Tests.migration_args
    migrate = FifthLineageReceiptV244Tests.migrate

    def test_four_receipt_writer_denied_on_five_receipt_store(self):
        self.assertTrue(self.migrate())
        before = self.fixture.receipts()
        fifth = self.store.sql("SELECT * FROM pp_fifth_receipt_v244")
        args = dict(self.fixture.args, expected_schema_digest=self.new,
                    succession_schema_digest=self.old)
        self.assertFalse(self.runner.advance_quadruple_lineage_fenced_checkpoint(**args))
        self.assertEqual(self.store.head(), 2)
        self.assertEqual(self.fixture.receipts(), before)
        self.assertEqual(self.store.sql("SELECT * FROM pp_fifth_receipt_v244"), fifth)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(0,)])

    def test_legacy_guard_precedes_schema_validation(self):
        self.assertTrue(self.migrate())
        args = dict(self.fixture.args, expected_schema_digest=self.new,
                    succession_schema_digest=self.old)
        with patch.object(self.runner, "_v242_schema_locked", side_effect=AssertionError("legacy guard must run first")) as check:
            self.assertFalse(self.runner.advance_quadruple_lineage_fenced_checkpoint(**args))
            check.assert_not_called()
        self.assertEqual(self.store.head(), 2)



class CatalogBoundaryV247Tests(unittest.TestCase):
    def setUp(self):
        import pp_recovery_strict_ci_runner as runner
        import sqlite3
        self.runner = runner
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)

    def fill(self, count):
        for i in range(count):
            self.db.execute("CREATE TABLE t%d (value INTEGER)" % i)

    def test_legacy_manifest_bytes_unchanged(self):
        self.fill(32)
        self.assertEqual(self.runner._v223_storage_schema_manifest(self.db),
                         self.runner._v247_storage_schema_manifest(self.db))

    def test_legacy_limit_preserved(self):
        self.fill(33)
        with self.assertRaises(ValueError):
            self.runner._v223_storage_schema_manifest(self.db)
        self.assertTrue(self.runner._v247_storage_schema_manifest(self.db))

    def test_successor_exact_upper_boundary(self):
        import json
        self.fill(35)
        manifest = self.runner._v247_storage_schema_manifest(self.db)
        self.assertEqual(len(json.loads(manifest)["objects"]), 35)

    def test_successor_overflow_rejected(self):
        self.fill(36)
        with self.assertRaises(ValueError):
            self.runner._v247_storage_schema_manifest(self.db)

    def test_empty_catalog_rejected(self):
        with self.assertRaises(ValueError):
            self.runner._v247_storage_schema_manifest(self.db)

    def test_unsupported_object_rejected(self):
        self.fill(1)
        self.db.execute("CREATE VIEW unsupported AS SELECT * FROM t0")
        with self.assertRaises(ValueError):
            self.runner._v247_storage_schema_manifest(self.db)



class IndependentFenceV248Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = QuadrupleLineageWriterV241Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.old = self.fixture.args["expected_schema_digest"]
        self.gov = self.store.fixture
        with closing(sqlite3.connect(self.store.database)) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V238_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V248_FENCE_SQL:
                    target.execute(sql)
                for sql in ["CREATE TABLE pp_fifth_receipt_v244 (singleton INTEGER PRIMARY KEY CHECK(singleton=1), statement BLOB NOT NULL, key1 BLOB NOT NULL, key2 BLOB NOT NULL, signature1 BLOB NOT NULL, signature2 BLOB NOT NULL)","CREATE TRIGGER pp_fifth_v244_no_update BEFORE UPDATE ON pp_fifth_receipt_v244 BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END","CREATE TRIGGER pp_fifth_v244_no_delete BEFORE DELETE ON pp_fifth_receipt_v244 BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END"]:
                    target.execute(sql)
                self.new = hashlib.sha256(self.runner._v247_storage_schema_manifest(target)).digest()

    def migration_args(self):
        old = self.fixture.args
        args = dict(database=self.store.database, succession_schema_digest=self.old,
                    successor_schema_digest=self.new, previous_schema_digest=old["previous_schema_digest"],
                    receipt_schema_digest=old["receipt_schema_digest"], epoch_schema_digest=old["epoch_schema_digest"],
                    fence_schema_digest=old["fence_schema_digest"],
                    initial_registry=old["initial_registry"], initial_digest=old["initial_digest"],
                    initial_generation=old["initial_generation"], expected_final_generation=old["previous_generation"],
                    expected_final_digest=old["previous_digest"], expected_registry_id=old["expected_registry_id"],
                    governance_pins=old["expected_governance_digests"],
                    migration_generation=old["migration_generation"], migration_digest=old["migration_digest"],
                    epoch_generation=old["epoch_generation"], epoch_digest=old["epoch_digest"],
                    fence_generation=old["fence_generation"], fence_digest=old["fence_digest"],
                    succession_generation=old["succession_generation"], succession_digest=old["succession_digest"])
        return args


    def migrate(self, **changes):
        from pp_v243_signed_fence import succession_message
        a = dict(self.migration_args(), **changes)
        message = succession_message(a["expected_registry_id"], a["expected_final_generation"],
            a["expected_final_digest"], a["succession_schema_digest"], a["successor_schema_digest"],
            tuple((a[n+"_generation"], a[n+"_digest"]) for n in ("migration","epoch","fence","succession")),
            a["governance_pins"])
        a.setdefault("fifth_keys", self.gov.public)
        a.setdefault("fifth_signatures", tuple(k.sign(message) for k in self.gov.keys))
        return self.runner.migrate_v248_with_signed_fifth_lineage_receipt(**a)


    def advance(self, **changes):
        args = dict(self.fixture.args, expected_schema_digest=self.new,
                    succession_schema_digest=self.old, fifth_schema_digest=self.new,
                    fifth_generation=self.fixture.args["previous_generation"],
                    fifth_digest=self.fixture.args["previous_digest"])
        return self.runner.advance_v248_quintuple_lineage_checkpoint(**dict(args, **changes))

    def test_new_writer_preserves_five_receipts(self):
        before = self.fixture.receipts()
        self.assertTrue(self.migrate())
        fifth = self.store.sql("SELECT * FROM pp_fifth_receipt_v244")
        self.assertEqual(len(fifth), 1)
        self.assertTrue(self.advance())
        self.assertEqual(self.store.head(), 3)
        self.assertEqual(self.fixture.receipts(), before)
        self.assertEqual(self.store.sql("SELECT * FROM pp_fifth_receipt_v244"), fifth)

    def test_exact_six_rotated_triggers(self):
        self.assertTrue(self.migrate())
        rows = self.store.sql("SELECT name,sql FROM sqlite_schema WHERE name GLOB 'pp_v248_*'")
        self.assertEqual(len(rows), 6)
        self.assertEqual(dict(rows), {sql.split()[2]: sql for sql in self.runner._V248_FENCE_SQL})
        self.assertEqual(self.store.sql("SELECT name FROM sqlite_schema WHERE name GLOB 'pp_v242_*' OR name GLOB 'pp_v238_*'"), [])

    def test_v245_writer_denied(self):
        self.assertTrue(self.migrate())
        args = dict(self.fixture.args, expected_schema_digest=self.new,
                    succession_schema_digest=self.old, fifth_schema_digest=self.new,
                    fifth_generation=self.fixture.args["previous_generation"],
                    fifth_digest=self.fixture.args["previous_digest"])
        self.assertFalse(self.runner.advance_quintuple_lineage_fenced_checkpoint(**args))
        self.assertEqual(self.store.head(), 2)

    def test_v242_writer_denied(self):
        self.assertTrue(self.migrate())
        args = dict(self.fixture.args, expected_schema_digest=self.new, succession_schema_digest=self.old)
        self.assertFalse(self.runner.advance_quadruple_lineage_fenced_checkpoint(**args))
        self.assertEqual(self.store.head(), 2)

    def test_v238_capability_denied(self):
        import sqlite3
        from contextlib import closing
        self.assertTrue(self.migrate())
        with closing(sqlite3.connect(self.store.database)) as db:
            db.create_function("pp_v238_writer", 0, lambda: 1)
            with self.assertRaises(sqlite3.Error):
                db.execute("UPDATE pp_governance_checkpoint_v218 SET generation=9")
        self.assertEqual(self.store.head(), 2)

    def test_v242_capability_denied(self):
        import sqlite3
        from contextlib import closing
        self.assertTrue(self.migrate())
        with closing(sqlite3.connect(self.store.database)) as db:
            db.create_function("pp_v242_writer", 0, lambda: 1)
            with self.assertRaises(sqlite3.Error):
                db.execute("UPDATE pp_governance_checkpoint_v218 SET generation=9")
        self.assertEqual(self.store.head(), 2)

    def test_migration_rollback(self):
        before = self.fixture.receipts()
        with patch.object(self.runner, "_v240_succession_receipt_locked", side_effect=[True, False]):
            self.assertFalse(self.migrate())
        self.assertEqual(self.fixture.receipts(), before)
        self.assertEqual(self.store.sql("SELECT name FROM sqlite_schema WHERE name='pp_fifth_receipt_v244' OR name GLOB 'pp_v248_*'"), [])
        self.assertTrue(self.fixture.advance())

    def test_writer_rollback(self):
        self.assertTrue(self.migrate())
        before = self.fixture.receipts()
        fifth = self.store.sql("SELECT * FROM pp_fifth_receipt_v244")
        with patch.object(self.runner, "_v245_fifth_receipt_locked", side_effect=[fifth[0], None]):
            self.assertFalse(self.advance())
        self.assertEqual(self.store.head(), 2)
        self.assertEqual(self.fixture.receipts(), before)
        self.assertEqual(self.store.sql("SELECT * FROM pp_fifth_receipt_v244"), fifth)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(0,)])

    def test_concurrent_migration(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.migrate(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])

    def test_concurrent_writers(self):
        from concurrent.futures import ThreadPoolExecutor
        self.assertTrue(self.migrate())
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.advance(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])




class SixthLineageReceiptV250Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = FifthLineageReceiptV244Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.gov = self.fixture.gov
        self.assertTrue(self.fixture.migrate())
        self.before = self.fixture.fixture.receipts()
        self.fifth = self.store.sql("SELECT * FROM pp_fifth_receipt_v244")
        encoded = b"PALACO-PP:FIFTH-RECEIPT-ROW:v1\x00"
        for field in self.fifth[0][1:]:
            encoded += len(field).to_bytes(4, "big") + field
        self.fifth_row_digest = hashlib.sha256(encoded).digest()
        with closing(sqlite3.connect(self.store.database)) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V242_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V248_FENCE_SQL + self.runner._V250_RECEIPT_SQL:
                    target.execute(sql)
                self.new = hashlib.sha256(self.runner._v250_storage_schema_manifest(target)).digest()

    def migrate(self, **changes):
        from pp_v249_signed_fence import succession_message
        a = self.fixture.migration_args()
        a.update(fifth_schema_digest=self.fixture.new,
                 successor_schema_digest=self.new,
                 fifth_generation=a["expected_final_generation"],
                 fifth_digest=a["expected_final_digest"],
                 fifth_receipt_digest=self.fifth_row_digest)
        a.update(changes)
        lineage = tuple((a[n+"_generation"], a[n+"_digest"]) for n in
                        ("migration", "epoch", "fence", "succession"))
        message = succession_message(a["expected_registry_id"], a["expected_final_generation"],
            a["expected_final_digest"], a["fifth_schema_digest"], a["successor_schema_digest"],
            lineage + ((a["fifth_generation"], a["fifth_receipt_digest"]),), a["governance_pins"])
        a.setdefault("sixth_keys", self.gov.public)
        a.setdefault("sixth_signatures", tuple(k.sign(message) for k in self.gov.keys))
        return self.runner.migrate_v250_with_signed_sixth_lineage_receipt(**a)

    def assert_history_unchanged(self):
        self.assertEqual(self.fixture.fixture.receipts(), self.before)
        self.assertEqual(self.store.sql("SELECT * FROM pp_fifth_receipt_v244"), self.fifth)
        self.assertEqual(self.store.head(), 2)

    def assert_unmigrated(self):
        self.assert_history_unchanged()
        self.assertEqual(self.store.sql("SELECT name FROM sqlite_schema WHERE name='pp_sixth_receipt_v250' OR name GLOB 'pp_v248_*'"), [])
        self.assertEqual(len(self.store.sql("SELECT name FROM sqlite_schema WHERE name GLOB 'pp_v242_*'")), 6)

    def test_atomic_sixth_receipt(self):
        self.assertTrue(self.migrate())
        self.assert_history_unchanged()
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_sixth_receipt_v250"), [(1,)])
        self.assertEqual(len(self.store.sql("SELECT name FROM sqlite_schema WHERE name GLOB 'pp_v248_*'")), 6)

    def test_invalid_signature(self):
        self.assertFalse(self.migrate(sixth_signatures=(bytes(64), bytes(64))))
        self.assert_unmigrated()

    def test_signed_wrong_fifth_row_digest(self):
        self.assertFalse(self.migrate(fifth_receipt_digest=bytes(32)))
        self.assert_unmigrated()

    def test_signed_wrong_target_catalog(self):
        self.assertFalse(self.migrate(successor_schema_digest=bytes(32)))
        self.assert_unmigrated()

    def test_postcheck_failure_rolls_back(self):
        with patch.object(self.runner, "_v240_succession_receipt_locked", side_effect=[True, False]):
            self.assertFalse(self.migrate())
        self.assert_unmigrated()

    def test_repeated_migration_denied(self):
        self.assertTrue(self.migrate())
        before = self.store.sql("SELECT * FROM pp_sixth_receipt_v250")
        self.assertFalse(self.migrate())
        self.assertEqual(self.store.sql("SELECT * FROM pp_sixth_receipt_v250"), before)
        self.assert_history_unchanged()

    def test_concurrent_migration(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.migrate(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        self.assert_history_unchanged()
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_sixth_receipt_v250"), [(1,)])

    def test_sixth_catalog_boundary(self):
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(":memory:")) as db:
            for i in range(38):
                db.execute("CREATE TABLE t%d (value INTEGER)" % i)
            self.assertTrue(self.runner._v250_storage_schema_manifest(db))
            db.execute("CREATE TABLE overflow (value INTEGER)")
            with self.assertRaises(ValueError):
                self.runner._v250_storage_schema_manifest(db)




class SextupleLineageWriterV251Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = SixthLineageReceiptV250Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.assertTrue(self.fixture.migrate())
        self.sixth = self.store.sql("SELECT * FROM pp_sixth_receipt_v250")
        self.assertEqual(len(self.sixth), 1)
        self.old = self.fixture.fixture

    def advance(self, **changes):
        a = dict(self.old.fixture.args,
                 expected_schema_digest=self.fixture.new,
                 succession_schema_digest=self.old.old,
                 fifth_schema_digest=self.old.new,
                 fifth_generation=self.old.fixture.args["previous_generation"],
                 fifth_digest=self.old.fixture.args["previous_digest"],
                 sixth_generation=self.old.fixture.args["previous_generation"],
                 sixth_digest=self.old.fixture.args["previous_digest"],
                 fifth_receipt_digest=self.fixture.fifth_row_digest)
        return self.runner.advance_v251_sextuple_lineage_checkpoint(**dict(a, **changes))

    def assert_receipts_preserved(self):
        self.assertEqual(self.old.fixture.receipts(), self.fixture.before)
        self.assertEqual(self.store.sql("SELECT * FROM pp_fifth_receipt_v244"), self.fixture.fifth)
        self.assertEqual(self.store.sql("SELECT * FROM pp_sixth_receipt_v250"), self.sixth)

    def assert_no_write(self):
        self.assertEqual(self.store.head(), 2)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(0,)])
        self.assert_receipts_preserved()

    def test_six_receipts_preserved(self):
        self.assertTrue(self.advance())
        self.assertEqual(self.store.head(), 3)
        self.assert_receipts_preserved()

    def test_wrong_sixth_digest(self):
        self.assertFalse(self.advance(sixth_digest=bytes(32)))
        self.assert_no_write()

    def test_future_sixth_generation(self):
        self.assertFalse(self.advance(sixth_generation=3))
        self.assert_no_write()

    def test_boolean_sixth_generation(self):
        self.assertFalse(self.advance(sixth_generation=True))
        self.assert_no_write()

    def test_wrong_historical_schema(self):
        self.assertFalse(self.advance(fifth_schema_digest=bytes(32)))
        self.assert_no_write()

    def test_wrong_current_schema(self):
        self.assertFalse(self.advance(expected_schema_digest=bytes(32)))
        self.assert_no_write()

    def test_wrong_fifth_row_digest(self):
        self.assertFalse(self.advance(fifth_receipt_digest=bytes(32)))
        self.assert_no_write()

    def test_sixth_postcheck_rollback(self):
        with patch.object(self.runner, "_v251_sixth_receipt_locked",
                          side_effect=[self.sixth[0], None]) as check:
            self.assertFalse(self.advance())
            self.assertEqual(check.call_count, 2)
            self.assertIs(check.call_args_list[0].args[0], check.call_args_list[1].args[0])
        self.assert_no_write()

    def test_concurrent_writers(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.advance(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        self.assertEqual(self.store.head(), 3)
        self.assert_receipts_preserved()




class SextupleSnapshotV252Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = SextupleLineageWriterV251Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store

    def verify(self, advanced=False, **changes):
        old = self.fixture.old
        a = dict(old.fixture.args)
        for key in ("previous", "successor", "signatures", "governance_keys"):
            a.pop(key)
        previous_generation = a.pop("previous_generation")
        previous_digest = a.pop("previous_digest")
        successor_generation = a.pop("successor_generation")
        successor_digest = a.pop("successor_digest")
        a.update(governance_pins=a.pop("expected_governance_digests"),
                 final_generation=successor_generation if advanced else previous_generation,
                 final_digest=successor_digest if advanced else previous_digest,
                 expected_schema_digest=self.fixture.fixture.new,
                 succession_schema_digest=old.old, fifth_schema_digest=old.new,
                 fifth_generation=previous_generation, fifth_digest=previous_digest,
                 sixth_generation=previous_generation, sixth_digest=previous_digest,
                 fifth_receipt_digest=self.fixture.fixture.fifth_row_digest)
        return self.runner.verify_v252_sextuple_lineage_snapshot(**dict(a, **changes))

    def test_initial_snapshot(self):
        self.assertTrue(self.verify())
        self.fixture.assert_no_write()

    def test_historical_anchors_after_advance(self):
        self.assertTrue(self.fixture.advance())
        self.assertTrue(self.verify(advanced=True))
        self.assertEqual(self.store.head(), 3)
        self.fixture.assert_receipts_preserved()

    def test_stale_head_denied(self):
        self.assertTrue(self.fixture.advance())
        self.assertFalse(self.verify())
        self.assertEqual(self.store.head(), 3)

    def test_wrong_historical_digest(self):
        self.assertFalse(self.verify(fifth_digest=bytes(32)))
        self.fixture.assert_no_write()

    def test_wrong_sixth_digest(self):
        self.assertFalse(self.verify(sixth_digest=bytes(32)))
        self.fixture.assert_no_write()

    def test_wrong_current_schema(self):
        self.assertFalse(self.verify(expected_schema_digest=bytes(32)))
        self.fixture.assert_no_write()

    def test_wrong_fifth_row_digest(self):
        self.assertFalse(self.verify(fifth_receipt_digest=bytes(32)))
        self.fixture.assert_no_write()

    def test_read_only_snapshot_uses_one_connection(self):
        import sqlite3
        observed = []
        original = self.runner._v251_sixth_receipt_locked
        def inspect(connection, *args):
            observed.append(connection)
            self.assertTrue(connection.in_transaction)
            self.assertEqual(connection.execute("PRAGMA query_only").fetchone(), (1,))
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute("CREATE TABLE forbidden_snapshot_write (id INTEGER)")
            return original(connection, *args)
        with patch.object(self.runner, "_v251_sixth_receipt_locked", side_effect=inspect):
            self.assertTrue(self.verify())
        self.assertEqual(len(observed), 1)
        self.fixture.assert_no_write()

    def test_missing_database_not_created(self):
        from pathlib import Path
        missing = str(Path(self.store.database).with_name("missing-v252-snapshot.sqlite"))
        self.assertFalse(self.verify(database=missing))
        self.assertFalse(Path(missing).exists())




class HistoricalWriterV253Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = SextupleSnapshotV252Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.writer = self.fixture.fixture
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        old = self.writer.old
        self.args = dict(old.fixture.args,
                         expected_schema_digest=self.writer.fixture.new,
                         succession_schema_digest=old.old,
                         fifth_schema_digest=old.new,
                         fifth_generation=old.fixture.args["previous_generation"],
                         fifth_digest=old.fixture.args["previous_digest"],
                         sixth_generation=old.fixture.args["previous_generation"],
                         sixth_digest=old.fixture.args["previous_digest"],
                         fifth_receipt_digest=self.writer.fixture.fifth_row_digest)

    def advance(self, **changes):
        return self.runner.advance_v253_sextuple_lineage_checkpoint(**dict(self.args, **changes))

    def next_transition(self):
        import json
        import hashlib
        gov = self.store.fixture
        g = self.args["successor_generation"]
        old_raw = self.args["successor"]
        new = json.loads(old_raw)
        new["generation"] = g + 1
        new_raw = gov.encode(new)
        od = hashlib.sha256(old_raw).digest()
        nd = hashlib.sha256(new_raw).digest()
        msg = gov.domain + gov.encode({
            "schema": "palaco-pp-registry-quorum-v1",
            "registry_id": self.args["expected_registry_id"],
            "governance_sha256": sorted(p.hex() for p in gov.pins),
            "threshold": 2, "previous_generation": g, "successor_generation": g + 1,
            "previous_sha256": od.hex(), "successor_sha256": nd.hex(),
        })
        self.args.update(previous=old_raw, successor=new_raw,
                         previous_digest=od, successor_digest=nd,
                         previous_generation=g, successor_generation=g + 1,
                         signatures=tuple(k.sign(msg) for k in gov.keys))

    def test_three_successive_writes_and_snapshot(self):
        for generation in (3, 4, 5):
            self.assertTrue(self.advance())
            self.assertEqual(self.store.head(), generation)
            self.writer.assert_receipts_preserved()
            self.assertTrue(self.fixture.verify(final_generation=generation,
                final_digest=self.args["successor_digest"]))
            self.next_transition()

    def test_stale_transition_replay(self):
        self.assertTrue(self.advance())
        self.assertFalse(self.advance())
        self.assertEqual(self.store.head(), 3)
        self.writer.assert_receipts_preserved()

    def test_wrong_historical_anchor_after_advance(self):
        self.assertTrue(self.advance())
        self.next_transition()
        self.assertFalse(self.advance(fifth_digest=bytes(32)))
        self.assertEqual(self.store.head(), 3)
        self.writer.assert_receipts_preserved()

    def test_historical_postcheck_rollback(self):
        self.assertTrue(self.advance())
        self.next_transition()
        with patch.object(self.runner, "_v252_historical_anchor_locked",
                          side_effect=[True, True, False]):
            self.assertFalse(self.advance())
        self.assertEqual(self.store.head(), 3)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(1,)])
        self.writer.assert_receipts_preserved()

    def test_concurrent_second_transition(self):
        from concurrent.futures import ThreadPoolExecutor
        self.assertTrue(self.advance())
        self.next_transition()
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.advance(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        self.assertEqual(self.store.head(), 4)
        self.writer.assert_receipts_preserved()



class IndependentSextupleMigrationV254Fixture(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = FifthLineageReceiptV244Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.gov = self.fixture.gov
        self.assertTrue(self.fixture.migrate())
        self.before = self.fixture.fixture.receipts()
        self.fifth = self.store.sql("SELECT * FROM pp_fifth_receipt_v244")
        encoded = b"PALACO-PP:FIFTH-RECEIPT-ROW:v1\x00"
        for field in self.fifth[0][1:]:
            encoded += len(field).to_bytes(4, "big") + field
        self.fifth_row_digest = hashlib.sha256(encoded).digest()
        with closing(sqlite3.connect(self.store.database)) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V242_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V254_FENCE_SQL + self.runner._V250_RECEIPT_SQL:
                    target.execute(sql)
                self.new = hashlib.sha256(self.runner._v250_storage_schema_manifest(target)).digest()

    def migrate(self, **changes):
        from pp_v249_signed_fence import succession_message
        a = self.fixture.migration_args()
        a.update(fifth_schema_digest=self.fixture.new,
                 successor_schema_digest=self.new,
                 fifth_generation=a["expected_final_generation"],
                 fifth_digest=a["expected_final_digest"],
                 fifth_receipt_digest=self.fifth_row_digest)
        a.update(changes)
        lineage = tuple((a[n+"_generation"], a[n+"_digest"]) for n in
                        ("migration", "epoch", "fence", "succession"))
        message = succession_message(a["expected_registry_id"], a["expected_final_generation"],
            a["expected_final_digest"], a["fifth_schema_digest"], a["successor_schema_digest"],
            lineage + ((a["fifth_generation"], a["fifth_receipt_digest"]),), a["governance_pins"])
        a.setdefault("sixth_keys", self.gov.public)
        a.setdefault("sixth_signatures", tuple(k.sign(message) for k in self.gov.keys))
        return self.runner.migrate_v254_with_signed_sixth_lineage_receipt(**a)


class IndependentSextupleFenceV254Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = IndependentSextupleMigrationV254Fixture()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        old = self.fixture.fixture
        self.args = dict(old.fixture.args,
                         expected_schema_digest=self.fixture.new,
                         succession_schema_digest=old.old,
                         fifth_schema_digest=old.new,
                         fifth_generation=old.fixture.args["previous_generation"],
                         fifth_digest=old.fixture.args["previous_digest"],
                         sixth_generation=old.fixture.args["previous_generation"],
                         sixth_digest=old.fixture.args["previous_digest"],
                         fifth_receipt_digest=self.fixture.fifth_row_digest)

    next_transition = HistoricalWriterV253Tests.next_transition

    def advance(self, **changes):
        return self.runner.advance_v254_sextuple_lineage_checkpoint(**dict(self.args, **changes))

    def verify(self, generation, digest):
        a = dict(self.args)
        for key in ("previous", "successor", "previous_generation", "successor_generation",
                    "previous_digest", "successor_digest", "signatures", "governance_keys"):
            a.pop(key)
        a.update(governance_pins=a.pop("expected_governance_digests"),
                 final_generation=generation, final_digest=digest)
        return self.runner.verify_v254_sextuple_lineage_snapshot(**a)

    def assert_preserved(self, sixth):
        self.assertEqual(self.fixture.fixture.fixture.receipts(), self.fixture.before)
        self.assertEqual(self.store.sql("SELECT * FROM pp_fifth_receipt_v244"), self.fixture.fifth)
        self.assertEqual(self.store.sql("SELECT * FROM pp_sixth_receipt_v250"), sixth)

    def test_exact_fence_rotation(self):
        self.assertTrue(self.fixture.migrate())
        rows = self.store.sql("SELECT name,sql FROM sqlite_schema WHERE name GLOB 'pp_v254_*'")
        self.assertEqual(len(rows), 6)
        self.assertEqual(dict(rows), {sql.split()[2]: sql for sql in self.runner._V254_FENCE_SQL})
        self.assertEqual(self.store.sql("SELECT name FROM sqlite_schema WHERE name GLOB 'pp_v248_*' OR name GLOB 'pp_v242_*'"), [])

    def test_three_writes_and_snapshots(self):
        self.assertTrue(self.fixture.migrate())
        sixth = self.store.sql("SELECT * FROM pp_sixth_receipt_v250")
        self.assertEqual(len(sixth), 1)
        for generation in (3, 4, 5):
            self.assertTrue(self.advance())
            self.assertEqual(self.store.head(), generation)
            self.assertTrue(self.verify(generation, self.args["successor_digest"]))
            self.assert_preserved(sixth)
            self.next_transition()

    def test_legacy_writers_denied(self):
        self.assertTrue(self.fixture.migrate())
        sixth = self.store.sql("SELECT * FROM pp_sixth_receipt_v250")
        for writer in (self.runner.advance_v251_sextuple_lineage_checkpoint,
                       self.runner.advance_v253_sextuple_lineage_checkpoint):
            self.assertFalse(writer(**self.args))
        self.assertEqual(self.store.head(), 2)
        self.assert_preserved(sixth)

    def test_legacy_sql_capabilities_denied(self):
        import sqlite3
        from contextlib import closing
        self.assertTrue(self.fixture.migrate())
        for capability in ("pp_v242_writer", "pp_v248_writer"):
            with closing(sqlite3.connect(self.store.database)) as db:
                db.create_function(capability, 0, lambda: 1)
                with self.assertRaises(sqlite3.Error):
                    db.execute("UPDATE pp_governance_checkpoint_v218 SET generation=9")
        self.assertEqual(self.store.head(), 2)

    def test_migration_rollback(self):
        with patch.object(self.runner, "_v240_succession_receipt_locked", side_effect=[True, False]):
            self.assertFalse(self.fixture.migrate())
        self.assertEqual(self.store.sql("SELECT name FROM sqlite_schema WHERE name='pp_sixth_receipt_v250' OR name GLOB 'pp_v254_*'"), [])
        self.assertEqual(len(self.store.sql("SELECT name FROM sqlite_schema WHERE name GLOB 'pp_v242_*'")), 6)
        self.assertEqual(self.store.head(), 2)

    def test_concurrent_migration(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.fixture.migrate(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_sixth_receipt_v250"), [(1,)])

    def test_writer_postcheck_rollback(self):
        self.assertTrue(self.fixture.migrate())
        sixth = self.store.sql("SELECT * FROM pp_sixth_receipt_v250")
        with patch.object(self.runner, "_v251_sixth_receipt_locked", side_effect=[sixth[0], None]):
            self.assertFalse(self.advance())
        self.assertEqual(self.store.head(), 2)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(0,)])
        self.assert_preserved(sixth)

    def test_concurrent_writers(self):
        from concurrent.futures import ThreadPoolExecutor
        self.assertTrue(self.fixture.migrate())
        sixth = self.store.sql("SELECT * FROM pp_sixth_receipt_v250")
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.advance(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        self.assertEqual(self.store.head(), 3)
        self.assert_preserved(sixth)




class SeventhLineageReceiptV256Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = HistoricalWriterV253Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.gov = self.store.fixture
        self.sixth = self.store.sql("SELECT * FROM pp_sixth_receipt_v250")
        encoded = b"PALACO-PP:SIXTH-RECEIPT-ROW:v1\x00"
        for field in self.sixth[0][1:]:
            encoded += len(field).to_bytes(4, "big") + field
        self.row_digest = hashlib.sha256(encoded).digest()
        with closing(sqlite3.connect(self.store.database)) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V248_FENCE_SQL:
                    target.execute("DROP TRIGGER " + sql.split()[2])
                for sql in self.runner._V254_FENCE_SQL + self.runner._V256_RECEIPT_SQL:
                    target.execute(sql)
                self.new = hashlib.sha256(self.runner._v256_storage_schema_manifest(target)).digest()

    def migrate(self, **changes):
        from pp_v255_signed_fence import succession_message
        a = dict(self.fixture.args)
        for key in ("previous", "successor", "previous_generation", "successor_generation",
                    "previous_digest", "successor_digest", "signatures", "governance_keys"):
            a.pop(key)
        generation, digest = self.store.sql(
            "SELECT generation,digest FROM pp_governance_checkpoint_v218")[0]
        a.update(governance_pins=a.pop("expected_governance_digests"),
                 sixth_schema_digest=a.pop("expected_schema_digest"),
                 final_generation=generation, final_digest=digest,
                 sixth_receipt_digest=self.row_digest, successor_schema_digest=self.new)
        a.update(changes)
        lineage = tuple((a[n+"_generation"], a[n+"_digest"]) for n in
                        ("migration", "epoch", "fence", "succession"))
        lineage += ((a["fifth_generation"], a["fifth_receipt_digest"]),
                    (a["sixth_generation"], a["sixth_receipt_digest"]))
        message = succession_message(a["expected_registry_id"], a["final_generation"],
            a["final_digest"], a["sixth_schema_digest"], a["successor_schema_digest"],
            lineage, a["governance_pins"])
        a.setdefault("seventh_keys", self.gov.public)
        a.setdefault("seventh_signatures", tuple(k.sign(message) for k in self.gov.keys))
        return self.runner.migrate_v256_with_signed_seventh_lineage_receipt(**a)

    def assert_unmigrated(self):
        self.fixture.writer.assert_receipts_preserved()
        self.assertEqual(self.store.sql("SELECT name FROM sqlite_schema WHERE name='pp_seventh_receipt_v256' OR name GLOB 'pp_v254_*'"), [])
        self.assertEqual(len(self.store.sql("SELECT name FROM sqlite_schema WHERE name GLOB 'pp_v248_*'")), 6)

    def test_atomic_seventh_receipt(self):
        self.assertTrue(self.migrate())
        self.fixture.writer.assert_receipts_preserved()
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_seventh_receipt_v256"), [(1,)])
        self.assertEqual(len(self.store.sql("SELECT name FROM sqlite_schema WHERE name GLOB 'pp_v254_*'")), 6)
        self.assertEqual(self.store.head(), 2)

    def test_migration_after_three_writes(self):
        for generation in (3, 4, 5):
            self.assertTrue(self.fixture.advance())
            self.fixture.next_transition()
        self.assertTrue(self.migrate())
        self.assertEqual(self.store.head(), 5)
        self.fixture.writer.assert_receipts_preserved()
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(3,)])

    def test_wrong_sixth_row_digest(self):
        self.assertFalse(self.migrate(sixth_receipt_digest=bytes(32)))
        self.assert_unmigrated()

    def test_bad_signature(self):
        self.assertFalse(self.migrate(seventh_signatures=(bytes(64), bytes(64))))
        self.assert_unmigrated()

    def test_wrong_target_schema(self):
        self.assertFalse(self.migrate(successor_schema_digest=bytes(32)))
        self.assert_unmigrated()

    def test_postcheck_rollback(self):
        with patch.object(self.runner, "_v240_succession_receipt_locked", side_effect=[True, False]):
            self.assertFalse(self.migrate())
        self.assert_unmigrated()

    def test_replay_denied(self):
        self.assertTrue(self.migrate())
        before = self.store.sql("SELECT * FROM pp_seventh_receipt_v256")
        self.assertFalse(self.migrate())
        self.assertEqual(self.store.sql("SELECT * FROM pp_seventh_receipt_v256"), before)

    def test_concurrent_migration(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.migrate(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_seventh_receipt_v256"), [(1,)])
        self.fixture.writer.assert_receipts_preserved()

    def test_catalog_boundary(self):
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(":memory:")) as db:
            for i in range(41):
                db.execute("CREATE TABLE t%d (value INTEGER)" % i)
            self.assertTrue(self.runner._v256_storage_schema_manifest(db))
            db.execute("CREATE TABLE overflow (value INTEGER)")
            with self.assertRaises(ValueError):
                self.runner._v256_storage_schema_manifest(db)




# Candidate guard for a separately authenticated future schema migration.
class ImmutableReceiptV257Tests(unittest.TestCase):
    def setUp(self):
        import sqlite3
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        import pp_recovery_strict_ci_runner as runner
        self.runner = runner
        for sql in runner._V256_RECEIPT_SQL:
            self.db.execute(sql)

    def test_candidate_guard_operations(self):
        import sqlite3
        for recursive in (0, 1):
            with self.subTest(recursive=recursive):
                db = sqlite3.connect(":memory:")
                self.addCleanup(db.close)
                db.execute("PRAGMA recursive_triggers=" + str(recursive))
                for sql in self.runner._V256_RECEIPT_SQL:
                    db.execute(sql)
                db.execute(self.runner._V257_SEVENTH_INSERT_GUARD_SQL)
                db.execute("INSERT INTO pp_seventh_receipt_v256 VALUES (1,?,?,?,?,?)", (b"a",)*5)
                for verb in ("INSERT", "INSERT OR REPLACE", "INSERT OR IGNORE", "REPLACE"):
                    with self.subTest(verb=verb):
                        with self.assertRaises(sqlite3.IntegrityError):
                            db.execute(verb + " INTO pp_seventh_receipt_v256 VALUES (1,?,?,?,?,?)", (b"b",)*5)
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute("INSERT INTO pp_seventh_receipt_v256 VALUES (1,?,?,?,?,?) ON CONFLICT(singleton) DO UPDATE SET statement=excluded.statement", (b"b",)*5)
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute("UPDATE pp_seventh_receipt_v256 SET statement=?", (b"b",))
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute("DELETE FROM pp_seventh_receipt_v256")
                self.assertEqual(db.execute("SELECT * FROM pp_seventh_receipt_v256").fetchall(), [(1,b"a",b"a",b"a",b"a",b"a")])

    def test_historical_schema_not_silently_modified(self):
        self.assertEqual(len(self.runner._V256_RECEIPT_SQL), 3)
        self.assertFalse(any("no_replace" in sql for sql in self.runner._V256_RECEIPT_SQL))
        self.assertIsNone(self.db.execute("SELECT name FROM sqlite_schema WHERE name='pp_seventh_v257_no_replace'").fetchone())




class SeptupleSnapshotV258Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = SeventhLineageReceiptV256Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store

    def migrate(self, advances=0):
        for _ in range(advances):
            self.assertTrue(self.fixture.fixture.advance())
            self.fixture.fixture.next_transition()
        self.assertTrue(self.fixture.migrate())
        self.generation, self.digest = self.store.sql(
            "SELECT generation,digest FROM pp_governance_checkpoint_v218")[0]
        self.seventh = self.store.sql("SELECT * FROM pp_seventh_receipt_v256")
        self.assertEqual(len(self.seventh), 1)

    def verify(self, **changes):
        a = dict(self.fixture.fixture.args)
        for key in ("previous", "successor", "previous_generation", "successor_generation",
                    "previous_digest", "successor_digest", "signatures", "governance_keys"):
            a.pop(key)
        a.update(governance_pins=a.pop("expected_governance_digests"),
                 sixth_schema_digest=a.pop("expected_schema_digest"),
                 expected_schema_digest=self.fixture.new,
                 final_generation=self.generation, final_digest=self.digest,
                 sixth_receipt_digest=self.fixture.row_digest,
                 seventh_generation=self.generation, seventh_digest=self.digest)
        return self.runner.verify_v258_septuple_lineage_snapshot(**dict(a, **changes))

    def assert_preserved(self):
        self.fixture.fixture.writer.assert_receipts_preserved()
        self.assertEqual(self.store.sql("SELECT * FROM pp_seventh_receipt_v256"), self.seventh)
        self.assertEqual(self.store.head(), self.generation)

    def test_initial_snapshot(self):
        self.migrate()
        self.assertTrue(self.verify())
        self.assert_preserved()

    def test_snapshot_after_three_historical_writes(self):
        self.migrate(3)
        self.assertEqual(self.generation, 5)
        self.assertTrue(self.verify())
        self.assert_preserved()

    def test_wrong_schema_anchors(self):
        self.migrate()
        for key in ("previous_schema_digest", "receipt_schema_digest", "epoch_schema_digest",
                    "fence_schema_digest", "succession_schema_digest", "fifth_schema_digest",
                    "sixth_schema_digest", "expected_schema_digest"):
            with self.subTest(anchor=key):
                self.assertFalse(self.verify(**{key: bytes(32)}))
        self.assert_preserved()

    def test_wrong_receipt_row_hashes(self):
        self.migrate()
        for key in ("fifth_receipt_digest", "sixth_receipt_digest"):
            with self.subTest(anchor=key):
                self.assertFalse(self.verify(**{key: bytes(32)}))
        self.assert_preserved()

    def test_wrong_historical_checkpoints(self):
        self.migrate(3)
        for key in ("migration_digest", "epoch_digest", "fence_digest", "succession_digest",
                    "fifth_digest", "sixth_digest", "seventh_digest"):
            with self.subTest(anchor=key):
                self.assertFalse(self.verify(**{key: bytes(32)}))
        self.assert_preserved()

    def test_stale_and_future_generation(self):
        self.migrate(3)
        self.assertFalse(self.verify(final_generation=2))
        self.assertFalse(self.verify(seventh_generation=6))
        self.assertFalse(self.verify(seventh_generation=True))
        self.assert_preserved()

    def test_replaced_seventh_signature_denied(self):
        import sqlite3
        from contextlib import closing
        self.migrate()
        with closing(sqlite3.connect(self.store.database)) as db:
            db.execute("PRAGMA recursive_triggers=OFF")
            row = self.seventh[0]
            db.execute("INSERT OR REPLACE INTO pp_seventh_receipt_v256 VALUES (?,?,?,?,?,?)",
                       (*row[:5], bytes(64)))
            db.commit()
        self.assertFalse(self.verify())
        self.assertEqual(self.store.head(), self.generation)

    def test_query_only_connection(self):
        import sqlite3
        self.migrate()
        original = self.runner._v258_seventh_receipt_locked
        observed = []
        def check(connection, args):
            self.assertEqual(connection.execute("PRAGMA query_only").fetchone(), (1,))
            self.assertEqual(connection.execute("PRAGMA trusted_schema").fetchone(), (0,))
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute("CREATE TABLE forbidden_v258 (x INTEGER)")
            observed.append(True)
            return original(connection, args)
        with patch.object(self.runner, "_v258_seventh_receipt_locked", side_effect=check):
            self.assertTrue(self.verify())
        self.assertEqual(observed, [True])
        self.assert_preserved()

    def test_missing_database_not_created(self):
        from pathlib import Path
        self.migrate()
        missing = Path(self.store.database).with_name("absent-v258.sqlite")
        self.assertFalse(missing.exists())
        self.assertFalse(self.verify(database=str(missing)))
        self.assertFalse(missing.exists())
        self.assert_preserved()




class SeptupleWriterV259Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = SeptupleSnapshotV258Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store

    def migrate(self, advances=0):
        self.fixture.migrate(advances)
        self.historical = self.fixture.fixture.fixture
        self.args = dict(self.historical.args,
                         sixth_schema_digest=self.historical.args["expected_schema_digest"],
                         expected_schema_digest=self.fixture.fixture.new,
                         sixth_receipt_digest=self.fixture.fixture.row_digest,
                         seventh_generation=self.fixture.generation,
                         seventh_digest=self.fixture.digest)

    def advance(self, **changes):
        return self.runner.advance_v259_septuple_lineage_checkpoint(**dict(self.args, **changes))

    next_transition = HistoricalWriterV253Tests.next_transition

    def assert_preserved(self, generation):
        self.historical.writer.assert_receipts_preserved()
        self.assertEqual(self.store.sql("SELECT * FROM pp_seventh_receipt_v256"), self.fixture.seventh)
        self.assertEqual(self.store.head(), generation)

    def test_three_successive_writes_and_snapshots(self):
        self.migrate()
        for generation in (3, 4, 5):
            self.assertTrue(self.advance())
            self.assert_preserved(generation)
            self.assertTrue(self.fixture.verify(final_generation=generation,
                final_digest=self.args["successor_digest"]))
            self.next_transition()

    def test_writer_after_historical_migration(self):
        self.migrate(3)
        self.assertTrue(self.advance())
        self.assert_preserved(6)
        self.assertTrue(self.fixture.verify(final_generation=6, final_digest=self.args["successor_digest"]))

    def test_bad_seventh_anchor(self):
        self.migrate()
        for changes in (dict(seventh_digest=bytes(32)), dict(seventh_generation=True),
                        dict(seventh_generation=3), dict(sixth_receipt_digest=bytes(32)),
                        dict(sixth_schema_digest=bytes(32))):
            with self.subTest(changes=changes):
                self.assertFalse(self.advance(**changes))
        self.assert_preserved(2)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(0,)])

    def test_seventh_postcheck_rollback(self):
        self.migrate()
        original = self.runner._v258_seventh_receipt_locked
        calls = []
        def check(connection, args):
            calls.append(connection)
            return original(connection, args) if len(calls) == 1 else None
        with patch.object(self.runner, "_v258_seventh_receipt_locked", side_effect=check):
            self.assertFalse(self.advance())
        self.assertEqual(len(calls), 2)
        self.assertIs(calls[0], calls[1])
        self.assert_preserved(2)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(0,)])

    def test_stale_replay(self):
        self.migrate()
        self.assertTrue(self.advance())
        self.assertFalse(self.advance())
        self.assert_preserved(3)

    def test_concurrent_writers(self):
        from concurrent.futures import ThreadPoolExecutor
        self.migrate()
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.advance(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        self.assert_preserved(3)

    def test_legacy_writer_denied(self):
        self.migrate()
        a = dict(self.args)
        for key in ("sixth_schema_digest", "sixth_receipt_digest", "seventh_generation", "seventh_digest"):
            a.pop(key)
        self.assertFalse(self.runner.advance_v254_sextuple_lineage_checkpoint(**a))
        self.assert_preserved(2)




class AtomicProtectionV261Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        from pp_v260_receipt_protection import RECEIPT_TABLES, REPLACEMENT_GUARD_SQL
        self.fixture = SeptupleWriterV259Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.migrate()
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.gov = self.store.fixture
        self.tables = RECEIPT_TABLES
        self.guards = REPLACEMENT_GUARD_SQL
        self.before = tuple(self.store.sql("SELECT * FROM " + table)[0] for table in self.tables)
        with closing(sqlite3.connect(self.store.database)) as source:
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.guards + self.runner._V261_PROTECTION_SQL:
                    target.execute(sql)
                self.new = hashlib.sha256(self.runner._v261_storage_schema_manifest(target)).digest()

    def install(self, **changes):
        from pp_v260_receipt_protection import succession_message
        a = dict(self.fixture.args)
        for key in ("previous", "successor", "previous_generation", "successor_generation",
                    "previous_digest", "successor_digest", "signatures", "governance_keys"):
            a.pop(key)
        generation, digest = self.store.sql(
            "SELECT generation,digest FROM pp_governance_checkpoint_v218")[0]
        a.update(governance_pins=a.pop("expected_governance_digests"),
                 final_generation=generation, final_digest=digest,
                 protected_schema_digest=self.new)
        a.update(changes)
        protocols = (227, 232, 236, 240, 244, 250, 256)
        generations = tuple(a[n+"_generation"] for n in
                            ("migration", "epoch", "fence", "succession", "fifth", "sixth", "seventh"))
        lineage = tuple((g, self.runner._v261_receipt_row_digest(p, row))
                        for p, g, row in zip(protocols, generations, self.before))
        message = succession_message(a["expected_registry_id"], a["final_generation"],
            a["final_digest"], a["expected_schema_digest"], a["protected_schema_digest"],
            lineage, a["governance_pins"])
        a.setdefault("protection_keys", self.gov.public)
        a.setdefault("protection_signatures", tuple(k.sign(message) for k in self.gov.keys))
        return self.runner.install_v261_receipt_protection(**a)

    def assert_preserved(self):
        self.assertEqual(tuple(self.store.sql("SELECT * FROM " + table)[0]
                               for table in self.tables), self.before)

    def assert_uninstalled(self):
        self.assert_preserved()
        self.assertEqual(self.store.sql("SELECT name FROM sqlite_schema WHERE name GLOB 'pp_v260_receipt_*' OR name GLOB 'pp_protection_*v261*'"), [])

    def test_atomic_installation(self):
        self.assertTrue(self.install())
        self.assert_preserved()
        self.assertEqual(self.store.head(), 2)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_protection_receipt_v261"), [(1,)])
        self.assertEqual(len(self.store.sql("SELECT name FROM sqlite_schema WHERE name GLOB 'pp_v260_receipt_*'")), 7)
        self.assertEqual(len(self.store.sql("SELECT name FROM sqlite_schema WHERE type='trigger' AND name GLOB 'pp_protection_v261_*'")), 3)

    def test_install_after_three_writes(self):
        for generation in (3, 4, 5):
            self.assertTrue(self.fixture.advance())
            self.fixture.next_transition()
        self.assertTrue(self.install())
        self.assertEqual(self.store.head(), 5)
        self.assert_preserved()

    def test_bad_signature_denied(self):
        self.assertFalse(self.install(protection_signatures=(bytes(64), bytes(64))))
        self.assert_uninstalled()

    def test_wrong_target_catalog_rollback(self):
        self.assertFalse(self.install(protected_schema_digest=bytes(32)))
        self.assert_uninstalled()

    def test_postcheck_rollback(self):
        with patch.object(self.runner, "_v261_receipt_rows_locked", side_effect=[self.before, ()]):
            self.assertFalse(self.install())
        self.assert_uninstalled()

    def test_replay_denied(self):
        self.assertTrue(self.install())
        before = self.store.sql("SELECT * FROM pp_protection_receipt_v261")
        self.assertFalse(self.install())
        self.assertEqual(self.store.sql("SELECT * FROM pp_protection_receipt_v261"), before)
        self.assert_preserved()

    def test_concurrent_installation(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: self.install(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_protection_receipt_v261"), [(1,)])
        self.assert_preserved()

    def test_real_receipt_replacement_denied(self):
        import sqlite3
        from contextlib import closing
        self.assertTrue(self.install())
        eighth = self.store.sql("SELECT * FROM pp_protection_receipt_v261")[0]
        for recursive in (0, 1):
            with closing(sqlite3.connect(self.store.database)) as db:
                db.execute("PRAGMA recursive_triggers=" + str(recursive))
                # Synthetic legacy capabilities: let SQLite prepare every historical
                # trigger and test the new guard rather than missing-function denial.
                for capability in ("pp_v227_migration", "pp_v232_epoch",
                                   "pp_v236_fence", "pp_v240_succession"):
                    db.create_function(capability, 0, lambda: 1)
                for table, row in zip(self.tables + ("pp_protection_receipt_v261",),
                                      self.before + (eighth,)):
                    for verb in ("INSERT", "INSERT OR REPLACE", "INSERT OR IGNORE", "REPLACE"):
                        with self.subTest(table=table, recursive=recursive, verb=verb):
                            with self.assertRaisesRegex(sqlite3.IntegrityError, 'immutable receipt'):
                                db.execute(verb + " INTO " + table + " VALUES (" +
                                           ",".join("?" for _ in row) + ")", row)
                    self.assertEqual(db.execute("SELECT * FROM " + table).fetchall(), [row])
        self.assert_preserved()

    def test_legacy_writer_denied_after_installation(self):
        self.assertTrue(self.install())
        self.assertFalse(self.fixture.advance())
        self.assertEqual(self.store.head(), 2)
        self.assert_preserved()

    def test_row_digest_type_and_protocol_separation(self):
        digest = self.runner._v261_receipt_row_digest
        self.assertNotEqual(digest(227, (1,)), digest(227, ("1",)))
        self.assertNotEqual(digest(227, (b"1",)), digest(227, ("1",)))
        self.assertNotEqual(digest(227, (1,)), digest(232, (1,)))
        with self.assertRaises(ValueError):
            digest(227, (1.0,))


class OctupleSnapshotV262Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = AtomicProtectionV261Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store

    def install(self, advances=0):
        for _ in range(advances):
            self.assertTrue(self.fixture.fixture.advance())
            self.fixture.fixture.next_transition()
        self.assertTrue(self.fixture.install())
        generation, digest = self.store.sql(
            "SELECT generation,digest FROM pp_governance_checkpoint_v218")[0]
        self.args = dict(self.fixture.fixture.args)
        for key in ("previous", "successor", "previous_generation",
                    "successor_generation", "previous_digest", "successor_digest",
                    "signatures", "governance_keys"):
            self.args.pop(key)
        self.args.update(governance_pins=self.args.pop("expected_governance_digests"),
                         final_generation=generation, final_digest=digest,
                         protection_generation=generation, protection_digest=digest,
                         protected_schema_digest=self.fixture.new)
        self.eighth = self.store.sql("SELECT * FROM pp_protection_receipt_v261")

    def verify(self, **changes):
        return self.runner.verify_v262_octuple_lineage_snapshot(**dict(self.args, **changes))

    def test_initial_and_historical_snapshots(self):
        self.install()
        self.assertIs(self.verify(), True)
        self.fixture.assert_preserved()
        self.assertEqual(self.store.sql("SELECT * FROM pp_protection_receipt_v261"), self.eighth)

    def test_snapshot_after_three_writes(self):
        self.install(3)
        self.assertEqual(self.args["final_generation"], 5)
        self.assertIs(self.verify(), True)
        self.fixture.assert_preserved()

    def test_wrong_schema_and_checkpoint_anchors(self):
        self.install()
        self.assertIs(self.verify(), True)
        for key in ("expected_schema_digest", "protected_schema_digest",
                    "previous_schema_digest", "receipt_schema_digest",
                    "epoch_schema_digest", "fence_schema_digest",
                    "succession_schema_digest", "fifth_schema_digest",
                    "sixth_schema_digest", "migration_digest", "epoch_digest",
                    "fence_digest", "succession_digest", "fifth_digest",
                    "sixth_digest", "seventh_digest", "protection_digest",
                    "fifth_receipt_digest", "sixth_receipt_digest"):
            with self.subTest(anchor=key):
                self.assertIs(self.verify(**{key: bytes(32)}), False)

    def test_each_protection_trigger_missing(self):
        import sqlite3
        from contextlib import closing
        self.install()
        self.assertIs(self.verify(), True)
        definitions = self.fixture.guards + self.runner._V261_PROTECTION_SQL
        triggers = [sql for sql in definitions if sql.startswith("CREATE TRIGGER ")]
        self.assertEqual(len(triggers), 10)
        with closing(sqlite3.connect(self.store.database)) as db:
            for sql in triggers:
                name = sql.split()[2]
                with self.subTest(trigger=name):
                    db.execute("DROP TRIGGER " + name)
                    db.commit()
                    self.assertIs(self.verify(), False)
                    db.execute(sql)
                    db.commit()
                    self.assertIs(self.verify(), True)

    def test_read_only_transaction(self):
        import sqlite3
        self.install()
        original = self.runner._v262_protection_receipt_locked
        observed = []
        def check(connection, *args):
            self.assertEqual(connection.execute("PRAGMA query_only").fetchone(), (1,))
            self.assertEqual(connection.execute("PRAGMA trusted_schema").fetchone(), (0,))
            self.assertTrue(connection.in_transaction)
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute("CREATE TABLE forbidden_v262 (x INTEGER)")
            observed.append(True)
            return original(connection, *args)
        with patch.object(self.runner, "_v262_protection_receipt_locked", side_effect=check):
            self.assertIs(self.verify(), True)
        self.assertEqual(observed, [True])
        self.assertEqual(self.store.sql("SELECT * FROM pp_protection_receipt_v261"), self.eighth)

    def test_missing_database_and_invalid_generation(self):
        from pathlib import Path
        self.install()
        self.assertIs(self.verify(), True)
        missing = Path(self.store.database).with_name("absent-v262.sqlite")
        self.assertFalse(missing.exists())
        self.assertIs(self.verify(database=str(missing)), False)
        self.assertFalse(missing.exists())
        self.assertIs(self.verify(protection_generation=True), False)
        self.assertIs(self.verify(protection_generation=self.args["final_generation"] + 1), False)

    def test_missing_or_corrupted_protection_receipt(self):
        import sqlite3
        from contextlib import closing
        self.install()
        self.assertIs(self.verify(), True)
        triggers = [sql for sql in self.runner._V261_PROTECTION_SQL
                    if sql.startswith("CREATE TRIGGER ")]
        with closing(sqlite3.connect(self.store.database)) as db:
            for sql in triggers:
                db.execute("DROP TRIGGER " + sql.split()[2])
            db.execute("DELETE FROM pp_protection_receipt_v261")
            for sql in triggers:
                db.execute(sql)
            db.commit()
            self.assertIs(self.verify(), False)
            db.execute("INSERT INTO pp_protection_receipt_v261 VALUES (?,?,?,?,?,?)",
                       (*self.eighth[0][:5], bytes(64)))
            db.commit()
            self.assertIs(self.verify(), False)


class OctupleWriterV263Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = OctupleSnapshotV262Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store

    def install(self, advances=0):
        self.fixture.install(advances)
        self.writer = self.fixture.fixture.fixture
        self.args = self.writer.args
        self.protection = {key: self.fixture.args[key] for key in
                           ("protected_schema_digest", "protection_generation",
                            "protection_digest")}
        self.assertIs(self.fixture.verify(), True)

    def advance(self, **changes):
        args = dict(self.args, **self.protection)
        args.update(changes)
        return self.runner.advance_v263_octuple_lineage_checkpoint(**args)

    def state(self):
        return (
            self.store.sql("SELECT * FROM pp_governance_checkpoint_v218"),
            self.store.sql("SELECT * FROM pp_governance_journal_v219 ORDER BY generation"),
            tuple(self.store.sql("SELECT * FROM " + table)
                  for table in self.fixture.fixture.tables),
            self.store.sql("SELECT * FROM pp_protection_receipt_v261"),
            self.store.sql("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY name"),
        )

    def assert_preserved(self, generation):
        self.fixture.fixture.assert_preserved()
        self.assertEqual(self.store.sql("SELECT * FROM pp_protection_receipt_v261"),
                         self.fixture.eighth)
        self.assertEqual(self.store.head(), generation)

    def test_three_successive_writes_and_snapshots(self):
        self.install()
        for generation in (3, 4, 5):
            self.assertIs(self.advance(), True)
            self.assert_preserved(generation)
            self.assertIs(self.fixture.verify(final_generation=generation,
                          final_digest=self.args["successor_digest"]), True)
            self.writer.next_transition()
            self.args = self.writer.args
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(3,)])

    def test_write_after_historical_protection(self):
        self.install(3)
        self.assertIs(self.advance(), True)
        self.assert_preserved(6)
        self.assertIs(self.fixture.verify(final_generation=6,
                      final_digest=self.args["successor_digest"]), True)

    def test_concurrent_writers_and_replay(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        self.install()
        barrier = Barrier(2)
        def attempt(_):
            barrier.wait(timeout=5)
            return self.advance()
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(attempt, range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        self.assert_preserved(3)
        before = self.state()
        self.assertIs(self.advance(), False)
        self.assertEqual(self.state(), before)
        self.assertEqual(self.store.sql("SELECT count(*) FROM pp_governance_journal_v219"), [(1,)])

    def test_postverification_failure_rolls_back(self):
        self.install()
        before = self.state()
        original = self.runner._v263_verify_locked
        calls = []
        def check(connection, **anchors):
            calls.append((connection, anchors["final_generation"]))
            self.assertTrue(connection.in_transaction)
            if len(calls) == 1:
                return original(connection, **anchors)
            self.assertEqual(connection.execute(
                "SELECT generation FROM pp_governance_checkpoint_v218").fetchone(), (3,))
            return False
        with patch.object(self.runner, "_v263_verify_locked", side_effect=check):
            self.assertIs(self.advance(), False)
        self.assertEqual([generation for _, generation in calls], [2, 3])
        self.assertIs(calls[0][0], calls[1][0])
        self.assertEqual(self.state(), before)
        self.assertIs(self.fixture.verify(), True)

    def test_receipt_snapshot_mismatch_rolls_back(self):
        self.install()
        before = self.state()
        original = self.runner._v263_all_receipt_rows_locked
        calls = []
        def check(connection):
            rows = original(connection)
            calls.append(connection)
            if len(calls) == 1:
                return rows
            return rows[:-1] + (rows[-1][:-1] + (bytes(64),),)
        with patch.object(self.runner, "_v263_all_receipt_rows_locked", side_effect=check):
            self.assertIs(self.advance(), False)
        self.assertEqual(len(calls), 2)
        self.assertIs(calls[0], calls[1])
        self.assertEqual(self.state(), before)
        self.assertIs(self.fixture.verify(), True)

    def test_invalid_anchors_and_signatures(self):
        self.install()
        before = self.state()
        for changes in (dict(protected_schema_digest=bytes(32)),
                        dict(protection_digest=bytes(32)),
                        dict(protection_generation=True),
                        dict(protection_generation=3),
                        dict(signatures=(bytes(64), bytes(64)))):
            with self.subTest(changes=changes):
                self.assertIs(self.advance(**changes), False)
                self.assertEqual(self.state(), before)

    def test_legacy_writer_denied(self):
        self.install()
        before = self.state()
        self.assertIs(self.writer.advance(), False)
        self.assertEqual(self.state(), before)
        self.assertIs(self.advance(), True)
        self.assert_preserved(3)


class ExternalWitnessV264Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        self.fixture = OctupleWriterV263Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.install()
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.anchors = dict(self.fixture.fixture.args)
        self.keys = tuple(sorted(
            (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()),
            key=lambda key: hashlib.sha256(key.public_key().public_bytes(
                Encoding.Raw, PublicFormat.Raw)).digest()))
        self.public = tuple(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
                            for key in self.keys)
        self.pins = tuple(hashlib.sha256(key).digest() for key in self.public)
        self.witness = self.signed_witness()

    def signed_witness(self, keys=None, public=None, pins=None):
        keys = self.keys if keys is None else keys
        public = self.public if public is None else public
        pins = self.pins if pins is None else pins
        generation = self.anchors["final_generation"]
        digest = self.anchors["final_digest"]
        rows = self.fixture.fixture.fixture.before + (
            self.fixture.fixture.eighth[0],)
        receipt_digests = tuple(self.runner._v261_receipt_row_digest(p, row)
                                for p, row in zip((227, 232, 236, 240, 244, 250, 256, 261), rows))
        message = self.runner.v264_witness_message(
            self.anchors["expected_registry_id"], generation, digest,
            self.anchors["protected_schema_digest"], receipt_digests, pins)
        return dict(witness_generation=generation, witness_digest=digest,
                    minimum_generation=generation, minimum_digest=digest,
                    witness_keys=public, expected_witness_pins=pins,
                    witness_signatures=tuple(key.sign(message) for key in keys))

    def verify(self, **changes):
        args = dict(self.anchors, **self.witness)
        args.update(changes)
        return self.runner.verify_v264_external_checkpoint_snapshot(**args)

    def advance(self):
        self.assertIs(self.fixture.advance(), True)
        self.anchors.update(final_generation=self.fixture.args["successor_generation"],
                            final_digest=self.fixture.args["successor_digest"])
        self.fixture.writer.next_transition()
        self.fixture.args = self.fixture.writer.args

    def test_valid_independent_witness_and_no_mutation(self):
        before = self.fixture.state()
        self.assertIs(self.verify(), True)
        self.assertEqual(self.fixture.state(), before)

    def test_historical_witness_on_advanced_snapshot(self):
        self.advance()
        self.advance()
        self.assertIs(self.verify(), True)
        self.witness = self.signed_witness()
        self.assertIs(self.verify(), True)

    def test_restored_sqlite_copy_below_external_floor(self):
        import sqlite3
        from pathlib import Path
        from contextlib import closing
        old_anchors = dict(self.anchors)
        old_witness = dict(self.witness)
        restored = Path(self.store.database).with_name("v264-restored.sqlite")
        with closing(sqlite3.connect(self.store.database)) as source:
            with closing(sqlite3.connect(restored)) as target:
                source.backup(target)
        self.advance()
        self.witness = self.signed_witness()
        self.assertIs(self.verify(), True)
        old_anchors["database"] = str(restored)
        self.assertIs(self.runner.verify_v262_octuple_lineage_snapshot(**old_anchors), True)
        self.assertIs(self.runner.verify_v264_external_checkpoint_snapshot(
            **dict(old_anchors, **self.witness)), False)
        stale = dict(old_witness, minimum_generation=self.witness["minimum_generation"],
                     minimum_digest=self.witness["minimum_digest"])
        self.assertIs(self.runner.verify_v264_external_checkpoint_snapshot(
            **dict(old_anchors, **stale)), False)

    def test_conflicting_floor_and_witness_digests(self):
        self.assertIs(self.verify(), True)
        for changes in (dict(minimum_digest=bytes(32)),
                        dict(witness_digest=bytes(32)),
                        dict(minimum_generation=True),
                        dict(witness_generation=True),
                        dict(minimum_generation=self.witness["witness_generation"] + 1)):
            with self.subTest(changes=changes):
                self.assertIs(self.verify(**changes), False)

    def test_signature_pin_and_key_manipulation(self):
        self.assertIs(self.verify(), True)
        for changes in (
                dict(witness_signatures=(bytes(64), self.witness["witness_signatures"][1])),
                dict(witness_signatures=self.witness["witness_signatures"][::-1]),
                dict(witness_keys=self.public[::-1]),
                dict(expected_witness_pins=self.pins[::-1]),
                dict(expected_witness_pins=(self.pins[0], self.pins[0])),
                dict(witness_keys=(self.public[0], self.public[0])),
                dict(witness_keys=()), dict(witness_signatures=())):
            with self.subTest(changes=changes):
                self.assertIs(self.verify(**changes), False)

    def test_governance_key_reuse_denied(self):
        import hashlib
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        governance_key = self.fixture.fixture.fixture.gov.keys[0]
        keys = tuple(sorted((governance_key, self.keys[0]),
                            key=lambda key: hashlib.sha256(key.public_key().public_bytes(
                                Encoding.Raw, PublicFormat.Raw)).digest()))
        public = tuple(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
                       for key in keys)
        pins = tuple(hashlib.sha256(key).digest() for key in public)
        self.assertTrue(set(pins).intersection(self.anchors["governance_pins"]))
        self.assertIs(self.verify(**self.signed_witness(keys, public, pins)), False)

    def test_receipt_digest_binding(self):
        self.assertIs(self.verify(), True)
        original = self.runner._v263_all_receipt_rows_locked
        def changed(connection):
            rows = original(connection)
            return rows[:-1] + (rows[-1][:-1] + (bytes(64),),)
        with patch.object(self.runner, "_v263_all_receipt_rows_locked", side_effect=changed):
            self.assertIs(self.verify(), False)

    def test_read_only_transaction(self):
        import sqlite3
        original = self.runner._v263_verify_locked
        observed = []
        def check(connection, *args, **kwargs):
            self.assertTrue(connection.in_transaction)
            self.assertEqual(connection.execute("PRAGMA query_only").fetchone(), (1,))
            self.assertEqual(connection.execute("PRAGMA trusted_schema").fetchone(), (0,))
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute("CREATE TABLE forbidden_v264 (x INTEGER)")
            observed.append(True)
            return original(connection, *args, **kwargs)
        with patch.object(self.runner, "_v263_verify_locked", side_effect=check):
            self.assertIs(self.verify(), True)
        self.assertEqual(observed, [True])


class WitnessBoundWriterV265Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = ExternalWitnessV264Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.writer = self.fixture.fixture
        self.store = self.fixture.store
        self.assertIs(self.fixture.verify(), True)

    def advance(self, **changes):
        args = dict(self.writer.args, **self.writer.protection)
        args.update(self.fixture.witness)
        args.update(changes)
        return self.runner.advance_v265_witness_bound_checkpoint(**args)

    def next_transition(self):
        self.fixture.anchors.update(
            final_generation=self.writer.args["successor_generation"],
            final_digest=self.writer.args["successor_digest"])
        self.writer.writer.next_transition()
        self.writer.args = self.writer.writer.args

    def test_successive_witness_bound_transactions(self):
        for generation in (3, 4, 5):
            self.assertIs(self.advance(), True)
            self.writer.assert_preserved(generation)
            self.next_transition()
            self.assertIs(self.fixture.verify(), True)
            self.fixture.witness = self.fixture.signed_witness()
            self.assertIs(self.fixture.verify(), True)
        self.assertEqual(self.store.sql(
            "SELECT count(*) FROM pp_governance_journal_v219"), [(3,)])

    def test_invalid_external_evidence_no_mutation(self):
        before = self.writer.state()
        for changes in (dict(witness_signatures=(bytes(64), bytes(64))),
                        dict(minimum_digest=bytes(32)),
                        dict(witness_digest=bytes(32)),
                        dict(witness_keys=()),
                        dict(expected_witness_pins=()),
                        dict(minimum_generation=True),
                        dict(witness_generation=3)):
            with self.subTest(changes=changes):
                self.assertIs(self.advance(**changes), False)
                self.assertEqual(self.writer.state(), before)

    def test_post_witness_failure_rolls_back(self):
        before = self.writer.state()
        original = self.runner._v265_witness_locked
        calls = []
        def check(connection, *args, **kwargs):
            calls.append((connection, kwargs["final_generation"],
                          connection.in_transaction))
            if len(calls) == 1:
                return original(connection, *args, **kwargs)
            self.assertEqual(connection.execute(
                "SELECT generation FROM pp_governance_checkpoint_v218").fetchone(), (3,))
            self.assertEqual(connection.execute(
                "SELECT count(*) FROM pp_governance_journal_v219").fetchone(), (1,))
            return False
        with patch.object(self.runner, "_v265_witness_locked", side_effect=check):
            self.assertIs(self.advance(), False)
        self.assertEqual([(g, active) for _, g, active in calls], [(2, True), (3, True)])
        self.assertIs(calls[0][0], calls[1][0])
        self.assertEqual(self.writer.state(), before)
        self.assertIs(self.fixture.verify(), True)

    def test_concurrent_witness_bound_writers_and_replay(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        barrier = Barrier(2)
        def attempt(_):
            barrier.wait(timeout=5)
            return self.advance()
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(attempt, range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        self.writer.assert_preserved(3)
        before = self.writer.state()
        self.assertIs(self.advance(), False)
        self.assertEqual(self.writer.state(), before)

    def test_restored_database_below_external_floor(self):
        import sqlite3
        from pathlib import Path
        from contextlib import closing
        restored = Path(self.store.database).with_name("v265-restored.sqlite")
        old_args = dict(self.writer.args, **self.writer.protection)
        with closing(sqlite3.connect(self.store.database)) as source:
            with closing(sqlite3.connect(restored)) as target:
                source.backup(target)
        self.assertIs(self.advance(), True)
        self.next_transition()
        self.fixture.witness = self.fixture.signed_witness()
        self.assertIs(self.fixture.verify(), True)
        old_args.update(database=str(restored))
        with closing(sqlite3.connect(restored)) as db:
            before = tuple(db.iterdump())
        self.assertIs(self.runner.advance_v265_witness_bound_checkpoint(
            **dict(old_args, **self.fixture.witness)), False)
        with closing(sqlite3.connect(restored)) as db:
            self.assertEqual(tuple(db.iterdump()), before)
        self.writer.assert_preserved(3)

    def test_receipt_snapshot_mismatch_rolls_back(self):
        before = self.writer.state()
        original = self.runner._v263_all_receipt_rows_locked
        calls = []
        def check(connection):
            rows = original(connection)
            calls.append(connection)
            if len(calls) == 4:
                return rows[:-1] + (rows[-1][:-1] + (bytes(64),),)
            return rows
        with patch.object(self.runner, "_v263_all_receipt_rows_locked", side_effect=check):
            self.assertIs(self.advance(), False)
        self.assertEqual(len(calls), 4)
        self.assertTrue(all(connection is calls[0] for connection in calls))
        self.assertEqual(self.writer.state(), before)
        self.assertIs(self.fixture.verify(), True)

    def test_legacy_v263_writer_still_requires_storage_fence(self):
        # Document the outstanding migration requirement, not a security PASS:
        # v263 can still advance without independently provisioned witness evidence.
        self.assertIs(self.writer.advance(), True)
        self.writer.assert_preserved(3)


class WitnessEnforcementV266Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        self.fixture = WitnessBoundWriterV265Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.external = self.fixture.fixture
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.writer = self.fixture.writer
        self.keys = tuple(sorted(self.external.fixture.fixture.fixture.gov.keys,
            key=lambda key: hashlib.sha256(key.public_key().public_bytes(
                Encoding.Raw, PublicFormat.Raw)).digest()))
        self.public = tuple(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
                            for key in self.keys)
        self.assertEqual(tuple(hashlib.sha256(key).digest() for key in self.public),
                         tuple(sorted(self.external.anchors["governance_pins"])))
        with closing(sqlite3.connect(self.store.database)) as source:
            self.old_catalog = self.runner._v261_storage_schema_manifest(source)
            self.rows = self.runner._v263_all_receipt_rows_locked(source)
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V266_ENFORCEMENT_SQL:
                    target.execute(sql)
                historical, current = self.runner._v266_catalog_locked(target)
                self.assertEqual(historical, self.old_catalog)
                self.successor = hashlib.sha256(current).digest()
        row_hashes = tuple(self.runner._v261_receipt_row_digest(p, row)
                           for p, row in zip((227, 232, 236, 240, 244, 250, 256, 261), self.rows))
        a = self.external.anchors
        w = self.external.witness
        witness_message = self.runner.v264_witness_message(
            a["expected_registry_id"], w["witness_generation"], w["witness_digest"],
            a["protected_schema_digest"], row_hashes, w["expected_witness_pins"])
        self.message = self.runner.v266_enforcement_message(
            witness_message, a["protected_schema_digest"], self.successor, tuple(sorted(a["governance_pins"])))
        self.signatures = tuple(key.sign(self.message) for key in self.keys)

    def install(self, **changes):
        args = dict(self.external.anchors, **self.external.witness)
        args.update(successor_catalog_digest=self.successor,
                    enforcement_keys=self.public, enforcement_signatures=self.signatures)
        args.update(changes)
        return self.runner.install_v266_witness_enforcement(**args)

    def test_signed_migration_preserves_eight_receipts_and_catalog(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.assertIs(self.install(), True)
        with closing(sqlite3.connect(self.store.database)) as db:
            historical, current = self.runner._v266_catalog_locked(db)
            self.assertEqual(historical, self.old_catalog)
            self.assertEqual(hashlib.sha256(current).digest(), self.successor)
            self.assertEqual(self.runner._v263_all_receipt_rows_locked(db), self.rows)
            self.assertEqual(db.execute(
                "SELECT * FROM pp_witness_receipt_v266").fetchall(),
                [(1, self.message, *self.public, *self.signatures)])
            definitions = db.execute(
                "SELECT sql FROM sqlite_schema WHERE name GLOB 'pp_witness_v266_*'").fetchall()
            self.assertEqual(len(definitions), 9)
            self.assertEqual({row[0] for row in definitions},
                {sql for sql in self.runner._V266_ENFORCEMENT_SQL if sql.startswith("CREATE TRIGGER ")})

    def test_legacy_writers_frozen(self):
        self.assertIs(self.install(), True)
        before = self.writer.state()
        self.assertIs(self.writer.advance(), False)
        self.assertIs(self.fixture.advance(), False)
        self.assertEqual(self.writer.state(), before)
        self.assertEqual(self.store.head(), 2)

    def test_ninth_receipt_immutable(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.install(), True)
        receipt = (1, self.message, *self.public, *self.signatures)
        for recursive in (0, 1):
            with closing(sqlite3.connect(self.store.database)) as db:
                db.execute("PRAGMA recursive_triggers=" + str(recursive))
                for verb in ("INSERT", "INSERT OR REPLACE", "INSERT OR IGNORE", "REPLACE"):
                    with self.subTest(recursive=recursive, verb=verb):
                        with self.assertRaises(sqlite3.IntegrityError):
                            db.execute(verb + " INTO pp_witness_receipt_v266 VALUES (?,?,?,?,?,?)", receipt)
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute("UPDATE pp_witness_receipt_v266 SET statement=?", (b"bad",))
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute("DELETE FROM pp_witness_receipt_v266")
                self.assertEqual(db.execute("SELECT * FROM pp_witness_receipt_v266").fetchall(), [receipt])

    def test_invalid_signatures_and_witness_leave_database_unchanged(self):
        before = self.writer.state()
        for changes in (dict(enforcement_signatures=(bytes(64), bytes(64))),
                        dict(enforcement_keys=self.public[::-1]),
                        dict(witness_signatures=(bytes(64), bytes(64))),
                        dict(minimum_digest=bytes(32)),
                        dict(successor_catalog_digest=bytes(32))):
            with self.subTest(changes=changes):
                self.assertIs(self.install(**changes), False)
                self.assertEqual(self.writer.state(), before)
                self.assertIs(self.external.verify(), True)

    def test_postcheck_failure_rolls_back_schema_and_receipt(self):
        before = self.writer.state()
        with patch.object(self.runner, "_v266_catalog_locked", side_effect=ValueError("injected")) as check:
            self.assertIs(self.install(), False)
        check.assert_called_once()
        self.assertEqual(self.writer.state(), before)
        self.assertIs(self.external.verify(), True)

    def test_concurrent_migration_and_replay(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        barrier = Barrier(2)
        def attempt(_):
            barrier.wait(timeout=5)
            return self.install()
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(attempt, range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        before = self.writer.state()
        receipt = self.store.sql("SELECT * FROM pp_witness_receipt_v266")
        self.assertEqual(len(receipt), 1)
        self.assertIs(self.install(), False)
        self.assertEqual(self.writer.state(), before)
        self.assertEqual(self.store.sql("SELECT * FROM pp_witness_receipt_v266"), receipt)

    def test_storage_fence_rejects_old_capability(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.install(), True)
        before = self.writer.state()
        with closing(sqlite3.connect(self.store.database)) as db:
            db.create_function("pp_v254_writer", 0, lambda: 1)
            for statement in (
                    "UPDATE pp_governance_checkpoint_v218 SET generation=generation",
                    "DELETE FROM pp_governance_checkpoint_v218"):
                with self.subTest(statement=statement):
                    with self.assertRaises(sqlite3.DatabaseError):
                        db.execute(statement)
        self.assertEqual(self.writer.state(), before)


class NonupleSnapshotV267Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = WitnessEnforcementV266Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.external = self.fixture.external
        self.assertIs(self.fixture.install(), True)
        w = self.external.witness
        self.args = dict(self.external.anchors, **w)
        self.args.update(successor_catalog_digest=self.fixture.successor,
                         enforcement_generation=w["witness_generation"],
                         enforcement_digest=w["witness_digest"],
                         enforcement_witness_keys=w["witness_keys"],
                         enforcement_witness_signatures=w["witness_signatures"])
        self.receipt = self.store.sql("SELECT * FROM pp_witness_receipt_v266")

    def verify(self, **changes):
        return self.runner.verify_v267_nonuple_lineage_snapshot(**dict(self.args, **changes))

    def test_valid_nonuple_snapshot_no_mutation(self):
        before = self.fixture.writer.state()
        self.assertIs(self.verify(), True)
        self.assertEqual(self.fixture.writer.state(), before)
        self.assertEqual(self.store.sql("SELECT * FROM pp_witness_receipt_v266"), self.receipt)
        self.assertIs(self.external.verify(), False)

    def test_each_of_nine_new_triggers_missing(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.verify(), True)
        definitions = [sql for sql in self.runner._V266_ENFORCEMENT_SQL
                       if sql.startswith("CREATE TRIGGER ")]
        self.assertEqual(len(definitions), 9)
        with closing(sqlite3.connect(self.store.database)) as db:
            for sql in definitions:
                name = sql.split()[2]
                with self.subTest(trigger=name):
                    db.execute("DROP TRIGGER " + name)
                    db.commit()
                    self.assertIs(self.verify(), False)
                    db.execute(sql)
                    db.commit()
                    self.assertIs(self.verify(), True)

    def test_ninth_receipt_missing_and_corrupted(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.verify(), True)
        guards = [sql for sql in self.runner._V266_ENFORCEMENT_SQL
                  if sql.startswith("CREATE TRIGGER ") and
                  " ON pp_witness_receipt_v266 " in sql]
        self.assertEqual(len(guards), 3)
        row = self.receipt[0]
        with closing(sqlite3.connect(self.store.database)) as db:
            for sql in guards:
                db.execute("DROP TRIGGER " + sql.split()[2])
            db.execute("DELETE FROM pp_witness_receipt_v266")
            for sql in guards:
                db.execute(sql)
            db.commit()
            self.assertIs(self.verify(), False)
            db.execute("INSERT INTO pp_witness_receipt_v266 VALUES (?,?,?,?,?,?)",
                       (*row[:5], bytes(64)))
            db.commit()
            self.assertIs(self.verify(), False)

    def test_historical_and_current_witness_manipulation(self):
        self.assertIs(self.verify(), True)
        for key in ("enforcement_witness_signatures", "witness_signatures"):
            with self.subTest(key=key):
                self.assertIs(self.verify(**{key: (bytes(64), self.args[key][1])}), False)
                self.assertIs(self.verify(**{key: self.args[key][::-1]}), False)
        for key in ("enforcement_witness_keys", "witness_keys", "expected_witness_pins"):
            with self.subTest(key=key):
                self.assertIs(self.verify(**{key: self.args[key][::-1]}), False)
                self.assertIs(self.verify(**{key: (self.args[key][0],) * 2}), False)

    def test_invalid_catalog_and_checkpoint_anchors(self):
        self.assertIs(self.verify(), True)
        for key in ("expected_schema_digest", "protected_schema_digest",
                    "successor_catalog_digest", "enforcement_digest",
                    "minimum_digest", "witness_digest", "protection_digest"):
            with self.subTest(key=key):
                self.assertIs(self.verify(**{key: bytes(32)}), False)
        for key in ("enforcement_generation", "minimum_generation", "witness_generation"):
            with self.subTest(key=key):
                self.assertIs(self.verify(**{key: True}), False)
                self.assertIs(self.verify(**{key: self.args["final_generation"] + 1}), False)

    def test_read_only_snapshot_transaction(self):
        import sqlite3
        original = self.runner._v267_nonuple_locked
        observed = []
        def check(connection, *args, **kwargs):
            self.assertTrue(connection.in_transaction)
            self.assertEqual(connection.execute("PRAGMA query_only").fetchone(), (1,))
            self.assertEqual(connection.execute("PRAGMA trusted_schema").fetchone(), (0,))
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute("CREATE TABLE forbidden_v267 (x INTEGER)")
            observed.append(True)
            return original(connection, *args, **kwargs)
        with patch.object(self.runner, "_v267_nonuple_locked", side_effect=check):
            self.assertIs(self.verify(), True)
        self.assertEqual(observed, [True])

    def test_pre_enforcement_copy_denied(self):
        import sqlite3
        from pathlib import Path
        from contextlib import closing
        self.assertIs(self.verify(), True)
        restored = Path(self.store.database).with_name("v267-pre-enforcement.sqlite")
        with closing(sqlite3.connect(self.store.database)) as source:
            with closing(sqlite3.connect(restored)) as target:
                source.backup(target)
                for sql in reversed(self.runner._V266_ENFORCEMENT_SQL):
                    if sql.startswith("CREATE TRIGGER "):
                        target.execute("DROP TRIGGER " + sql.split()[2])
                target.execute("DROP TABLE pp_witness_receipt_v266")
                target.commit()
        self.assertIs(self.external.verify(database=str(restored)), True)
        self.assertIs(self.verify(database=str(restored)), False)
        self.assertIs(self.verify(), True)


class NonupleWriterV268Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = NonupleSnapshotV267Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.external = self.fixture.external
        self.writer = self.fixture.fixture.writer
        self.assertIs(self.fixture.verify(), True)

    def advance(self, **changes):
        args = dict(self.writer.args, **self.writer.protection)
        for key in ("successor_catalog_digest", "enforcement_generation",
                    "enforcement_digest", "enforcement_witness_keys",
                    "enforcement_witness_signatures", "witness_generation",
                    "witness_digest", "minimum_generation", "minimum_digest",
                    "witness_keys", "witness_signatures", "expected_witness_pins"):
            args[key] = self.fixture.args[key]
        args.update(changes)
        return self.runner.advance_v268_nonuple_checkpoint(**args)

    def state(self):
        return (self.writer.state(), self.store.sql(
            "SELECT * FROM pp_witness_receipt_v266"))

    def next_transition(self):
        self.external.anchors.update(
            final_generation=self.writer.args["successor_generation"],
            final_digest=self.writer.args["successor_digest"])
        self.fixture.args.update(
            final_generation=self.external.anchors["final_generation"],
            final_digest=self.external.anchors["final_digest"])
        self.writer.writer.next_transition()
        self.writer.args = self.writer.writer.args

    def assert_preserved(self, generation):
        self.writer.assert_preserved(generation)
        self.assertEqual(self.store.sql("SELECT * FROM pp_witness_receipt_v266"),
                         self.fixture.receipt)

    def test_three_successive_nonuple_transactions(self):
        for generation in (3, 4, 5):
            self.assertIs(self.advance(), True)
            self.assert_preserved(generation)
            self.next_transition()
            self.assertIs(self.fixture.verify(), True)
            self.fixture.args.update(self.external.signed_witness())
            self.assertIs(self.fixture.verify(), True)
        self.assertEqual(self.store.sql(
            "SELECT count(*) FROM pp_governance_journal_v219"), [(3,)])

    def test_concurrent_writers_and_replay(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        barrier = Barrier(2)
        def attempt(_):
            barrier.wait(timeout=5)
            return self.advance()
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(attempt, range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        self.assert_preserved(3)
        before = self.state()
        self.assertIs(self.advance(), False)
        self.assertEqual(self.state(), before)

    def test_postverification_rollback(self):
        before = self.state()
        original = self.runner._v267_nonuple_locked
        calls = []
        def check(connection, *args, **kwargs):
            calls.append((connection, kwargs["final_generation"], connection.in_transaction))
            if len(calls) == 1:
                return original(connection, *args, **kwargs)
            self.assertEqual(connection.execute(
                "SELECT generation FROM pp_governance_checkpoint_v218").fetchone(), (3,))
            return False
        with patch.object(self.runner, "_v267_nonuple_locked", side_effect=check):
            self.assertIs(self.advance(), False)
        self.assertEqual([(g, active) for _, g, active in calls], [(2, True), (3, True)])
        self.assertIs(calls[0][0], calls[1][0])
        self.assertEqual(self.state(), before)
        self.assertIs(self.fixture.verify(), True)

    def test_ninth_receipt_snapshot_mismatch_rolls_back(self):
        before = self.state()
        original = self.runner._v268_all_receipt_rows_locked
        calls = []
        def check(connection):
            rows = original(connection)
            calls.append(connection)
            if len(calls) == 2:
                return rows[:-1] + (rows[-1][:-1] + (bytes(64),),)
            return rows
        with patch.object(self.runner, "_v268_all_receipt_rows_locked", side_effect=check):
            self.assertIs(self.advance(), False)
        self.assertEqual(len(calls), 2)
        self.assertIs(calls[0], calls[1])
        self.assertEqual(self.state(), before)

    def test_invalid_external_and_historical_anchors(self):
        before = self.state()
        for changes in (dict(successor_catalog_digest=bytes(32)),
                        dict(enforcement_digest=bytes(32)),
                        dict(minimum_digest=bytes(32)),
                        dict(witness_digest=bytes(32)),
                        dict(witness_signatures=(bytes(64), bytes(64))),
                        dict(enforcement_witness_signatures=(bytes(64), bytes(64))),
                        dict(minimum_generation=3)):
            with self.subTest(changes=changes):
                self.assertIs(self.advance(**changes), False)
                self.assertEqual(self.state(), before)

    def test_legacy_writers_remain_frozen(self):
        before = self.state()
        self.assertIs(self.writer.advance(), False)
        self.assertIs(self.fixture.fixture.fixture.advance(), False)
        self.assertEqual(self.state(), before)
        self.assertIs(self.advance(), True)
        self.assert_preserved(3)

    def test_capability_registration_and_revocation_order(self):
        import sqlite3
        original_connect = sqlite3.connect
        events = []
        class ObservedConnection(sqlite3.Connection):
            def create_function(self, name, count, function, **kwargs):
                if name in ("pp_v254_writer", "pp_v266_writer"):
                    events.append((name, function is not None, self.in_transaction))
                return super().create_function(name, count, function, **kwargs)
            def commit(self):
                events.append(("commit", False, self.in_transaction))
                return super().commit()
        def connect(*args, **kwargs):
            return original_connect(*args, factory=ObservedConnection, **kwargs)
        original_verify = self.runner._v267_nonuple_locked
        def verify(connection, *args, **kwargs):
            events.append(("verify", kwargs["final_generation"], connection.in_transaction))
            return original_verify(connection, *args, **kwargs)
        with patch.object(self.runner.sqlite3, "connect", side_effect=connect):
            with patch.object(self.runner, "_v267_nonuple_locked", side_effect=verify):
                self.assertIs(self.advance(), True)
        self.assertEqual(events, [
            ("verify", 2, True),
            ("pp_v254_writer", True, True),
            ("pp_v266_writer", True, True),
            ("verify", 3, True),
            ("pp_v266_writer", False, True),
            ("pp_v254_writer", False, True),
            ("commit", False, True)])
        self.assert_preserved(3)


class WitnessSuccessionV269Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import pp_recovery_strict_ci_runner as runner
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        self.runner = runner
        self.registry = "synthetic-v269"
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(10))
        self.raw = lambda key: key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.pin = lambda key: hashlib.sha256(self.raw(key)).digest()
        self.governance = tuple(self.pin(key) for key in self.keys[8:])
        self.root = self.pair(0, 1)
        self.root_pins = tuple(self.pin(key) for key in self.root)
        self.initial = self.runner.v269_witness_roster_digest(1, self.root_pins, bytes(32))
        self.mid = self.pair(2, 3)
        self.end = self.pair(4, 5)
        first, d1 = self.transition(self.root, self.mid, 1, self.initial, 3)
        second, d2 = self.transition(self.mid, self.end, 2, d1, 5)
        self.transitions = (first, second)
        self.args = dict(registry_id=self.registry, initial_epoch=1, initial_pins=self.root_pins,
            expected_initial_roster_digest=self.initial, transitions=self.transitions,
            governance_pins=self.governance, minimum_epoch=2, minimum_roster_digest=d1,
            expected_final_epoch=3, expected_final_roster_digest=d2)

    def pair(self, *indices):
        return tuple(sorted((self.keys[i] for i in indices), key=self.pin))

    def transition(self, old, new, epoch, previous, generation, checkpoint=None):
        import hashlib
        pins = tuple(self.pin(key) for key in new)
        digest = self.runner.v269_witness_roster_digest(epoch + 1, pins, previous)
        checkpoint = hashlib.sha256(str(generation).encode("ascii")).digest() if checkpoint is None else checkpoint
        message = self.runner.v269_witness_succession_message(
            self.registry, epoch, previous, digest, generation, checkpoint)
        return (pins, generation, checkpoint, tuple(self.raw(key) for key in old),
                tuple(key.sign(message) for key in old), tuple(self.raw(key) for key in new),
                tuple(key.sign(message) for key in new)), digest

    def verify(self, **changes):
        return self.runner.verify_v269_witness_succession(**dict(self.args, **changes))

    def test_two_successive_rotations_and_immutable_history(self):
        history = self.verify()
        self.assertIsInstance(history, tuple)
        self.assertEqual(len(history), 3)
        self.assertEqual(tuple(row[0] for row in history), (1, 2, 3))
        self.assertEqual(tuple(row[3] for row in history), (0, 3, 5))
        self.assertEqual(history[0][1], self.root_pins)
        self.assertEqual(history[1][2], self.args["minimum_roster_digest"])
        self.assertEqual(history[2][2], self.args["expected_final_roster_digest"])
        self.assertEqual(history[2][4], self.transitions[1][2])

    def test_permanent_retirement_rejects_reintroduction(self):
        self.assertIsNotNone(self.verify())
        for new in (self.root, self.pair(0, 6), self.pair(2, 7)):
            with self.subTest(pins=tuple(self.pin(key) for key in new)):
                third, digest = self.transition(self.end, new, 3,
                    self.args["expected_final_roster_digest"], 7)
                self.assertIsNone(self.verify(transitions=self.transitions + (third,),
                    expected_final_epoch=4, expected_final_roster_digest=digest))

    def test_partial_rotation_preserves_only_retained_key(self):
        new = self.pair(0, 2)
        first, d1 = self.transition(self.root, new, 1, self.initial, 3)
        second, d2 = self.transition(new, self.pair(0, 4), 2, d1, 5)
        self.assertIsNotNone(self.verify(transitions=(first, second),
            minimum_roster_digest=d1, expected_final_roster_digest=d2))
        third, d3 = self.transition(self.pair(0, 4), self.pair(1, 4), 3, d2, 7)
        self.assertIsNone(self.verify(transitions=(first, second, third),
            minimum_roster_digest=d1, expected_final_epoch=4, expected_final_roster_digest=d3))

    def test_every_transition_signature_required(self):
        self.assertIsNotNone(self.verify())
        for index in range(2):
            for field in (4, 6):
                for signer in range(2):
                    with self.subTest(transition=index, field=field, signer=signer):
                        rows = list(self.transitions)
                        row = list(rows[index])
                        signatures = list(row[field])
                        signatures[signer] = bytes(64)
                        row[field] = tuple(signatures)
                        rows[index] = tuple(row)
                        self.assertIsNone(self.verify(transitions=tuple(rows)))

    def test_fully_signed_conflicting_roster_denied_by_external_anchor(self):
        self.assertIsNotNone(self.verify())
        fork = self.pair(6, 7)
        first, d1 = self.transition(self.root, fork, 1, self.initial, 3)
        second, d2 = self.transition(fork, self.end, 2, d1, 5)
        self.assertIsNotNone(self.verify(transitions=(first, second),
            minimum_roster_digest=d1, expected_final_roster_digest=d2))
        self.assertIsNone(self.verify(transitions=(first, second),
            expected_final_roster_digest=d2))
        self.assertIsNone(self.verify(transitions=(first, second), minimum_roster_digest=d1))

    def test_rollback_and_invalid_external_anchors(self):
        self.assertIsNotNone(self.verify())
        for changes in (dict(transitions=self.transitions[:1], expected_final_epoch=2,
                             expected_final_roster_digest=self.args["minimum_roster_digest"],
                             minimum_epoch=3),
                        dict(expected_initial_roster_digest=bytes(32)),
                        dict(minimum_roster_digest=bytes(32)),
                        dict(expected_final_roster_digest=bytes(32)),
                        dict(initial_epoch=True), dict(minimum_epoch=True),
                        dict(expected_final_epoch=True),
                        dict(transitions=self.transitions * 513)):
            with self.subTest(changes=tuple(changes)):
                self.assertIsNone(self.verify(**changes))

    def test_governance_key_overlap_denied(self):
        self.assertIsNotNone(self.verify())
        for index in (8, 9):
            first, d1 = self.transition(self.root, self.pair(index, 2), 1, self.initial, 3)
            self.assertIsNone(self.verify(transitions=(first,), minimum_roster_digest=d1,
                expected_final_epoch=2, expected_final_roster_digest=d1))
        self.assertIsNone(self.verify(governance_pins=(self.root_pins[0], self.governance[0])))

    def test_checkpoint_and_registry_binding(self):
        self.assertIsNotNone(self.verify())
        self.assertIsNone(self.verify(registry_id="foreign-registry"))
        row = list(self.transitions[0])
        row[2] = bytes(32)
        self.assertIsNone(self.verify(transitions=(tuple(row), self.transitions[1])))
        for generation in (3, 2):
            second, d2 = self.transition(self.mid, self.end, 2,
                self.args["minimum_roster_digest"], generation)
            self.assertIsNone(self.verify(transitions=(self.transitions[0], second),
                expected_final_roster_digest=d2))

    def test_malformed_pairs_and_noop_rotation(self):
        self.assertIsNotNone(self.verify())
        for field in (3, 5):
            row = list(self.transitions[0])
            row[field] = row[field][::-1]
            self.assertIsNone(self.verify(transitions=(tuple(row), self.transitions[1])))
        first, d1 = self.transition(self.root, self.root, 1, self.initial, 3)
        self.assertIsNone(self.verify(transitions=(first,), minimum_roster_digest=d1,
            expected_final_epoch=2, expected_final_roster_digest=d1))


class LedgerBoundWitnessV270Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        self.fixture = NonupleWriterV268Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.snapshot = self.fixture.fixture
        self.external = self.fixture.external
        self.raw = lambda key: key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.pin = lambda key: hashlib.sha256(self.raw(key)).digest()
        self.old = self.external.keys
        self.new = tuple(sorted((Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()), key=self.pin))
        self.old_pins = self.external.pins
        self.new_pins = tuple(self.pin(key) for key in self.new)
        self.root = self.runner.v269_witness_roster_digest(1, self.old_pins, bytes(32))
        self.assertIs(self.fixture.advance(), True)
        self.fixture.next_transition()
        self.generation = self.snapshot.args["final_generation"]
        self.digest = self.snapshot.args["final_digest"]
        self.assertEqual(self.generation, 3)
        self.transition, self.end = self.rotation(self.generation, self.digest)
        self.args = dict(self.snapshot.args)
        del self.args["expected_witness_pins"]
        self.args.update(roster_initial_epoch=1, roster_initial_pins=self.old_pins,
            roster_initial_digest=self.root, roster_transitions=(self.transition,),
            roster_minimum_epoch=2, roster_minimum_digest=self.end,
            roster_final_epoch=2, roster_final_digest=self.end)
        self.args.update(self.witness(self.new, self.generation, self.digest))

    def rotation(self, generation, digest):
        end = self.runner.v269_witness_roster_digest(2, self.new_pins, self.root)
        message = self.runner.v269_witness_succession_message(
            self.snapshot.args["expected_registry_id"], 1, self.root, end, generation, digest)
        return (self.new_pins, generation, digest, tuple(self.raw(k) for k in self.old),
                tuple(k.sign(message) for k in self.old), tuple(self.raw(k) for k in self.new),
                tuple(k.sign(message) for k in self.new)), end

    def witness(self, keys, generation, digest):
        pins = tuple(self.pin(key) for key in keys)
        evidence = self.external.signed_witness(keys=keys,
            public=tuple(self.raw(key) for key in keys), pins=pins)
        # signed_witness uses the current authenticated head in the fixture.
        if generation != self.external.anchors["final_generation"] or digest != self.external.anchors["final_digest"]:
            old = dict(self.external.anchors)
            try:
                self.external.anchors.update(final_generation=generation, final_digest=digest)
                evidence = self.external.signed_witness(keys=keys,
                    public=tuple(self.raw(key) for key in keys), pins=pins)
            finally:
                self.external.anchors.clear()
                self.external.anchors.update(old)
        del evidence["expected_witness_pins"]
        return evidence

    def verify(self, **changes):
        return self.runner.verify_v270_ledger_bound_nonuple_snapshot(**dict(self.args, **changes))

    def test_real_activation_with_distinct_historical_and_current_pairs(self):
        before = self.fixture.state()
        self.assertIs(self.verify(), True)
        self.assertEqual(self.fixture.state(), before)

    def test_fully_signed_nonexistent_or_wrong_activation(self):
        self.assertIs(self.verify(), True)
        for generation, digest in ((4, bytes(32)), (3, bytes(32)), (1, bytes(32))):
            transition, end = self.rotation(generation, digest)
            self.assertIsNotNone(self.runner.verify_v269_witness_succession(
                registry_id=self.args["expected_registry_id"], initial_epoch=1,
                initial_pins=self.old_pins, expected_initial_roster_digest=self.root,
                transitions=(transition,), governance_pins=self.args["governance_pins"],
                minimum_epoch=2, minimum_roster_digest=end,
                expected_final_epoch=2, expected_final_roster_digest=end))
            self.assertIs(self.verify(roster_transitions=(transition,),
                roster_minimum_digest=end, roster_final_digest=end), False)

    def test_retired_pair_rejected_at_activation_boundary(self):
        self.assertIs(self.verify(), True)
        self.assertIs(self.verify(**self.witness(self.old, self.generation, self.digest)), False)

    def test_current_pair_cannot_sign_before_activation(self):
        self.assertIs(self.verify(), True)
        generation = self.args["enforcement_generation"]
        digest = self.args["enforcement_digest"]
        self.assertIs(self.verify(**self.witness(self.new, generation, digest)), False)

    def test_historical_pair_cannot_be_substituted(self):
        self.assertIs(self.verify(), True)
        historical = self.witness(self.new, self.args["enforcement_generation"],
                                  self.args["enforcement_digest"])
        self.assertIs(self.verify(enforcement_witness_keys=historical["witness_keys"],
            enforcement_witness_signatures=historical["witness_signatures"]), False)

    def test_roster_floor_and_final_anchors(self):
        self.assertIs(self.verify(), True)
        for key in ("roster_initial_digest", "roster_minimum_digest", "roster_final_digest"):
            with self.subTest(key=key):
                self.assertIs(self.verify(**{key: bytes(32)}), False)
        self.assertIs(self.verify(roster_transitions=(), roster_final_epoch=1,
            roster_final_digest=self.root), False)

    def test_exact_epoch_boundary(self):
        history = ((1, self.old_pins, self.root, 0, bytes(32)),
                   (2, self.new_pins, self.end, self.generation, self.digest))
        self.assertEqual(self.runner._v270_pins_at_generation(history, 2), self.old_pins)
        self.assertEqual(self.runner._v270_pins_at_generation(history, 3), self.new_pins)
        self.assertEqual(self.runner._v270_pins_at_generation(history, 4), self.new_pins)
        for value in (True, -1):
            with self.assertRaises(ValueError):
                self.runner._v270_pins_at_generation(history, value)

    def test_read_only_snapshot(self):
        import sqlite3
        original = self.runner._v270_nonuple_locked
        observed = []
        def check(connection, *args, **kwargs):
            self.assertTrue(connection.in_transaction)
            self.assertEqual(connection.execute("PRAGMA query_only").fetchone(), (1,))
            self.assertEqual(connection.execute("PRAGMA trusted_schema").fetchone(), (0,))
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute("CREATE TABLE forbidden_v270 (x INTEGER)")
            observed.append(True)
            return original(connection, *args, **kwargs)
        with patch.object(self.runner, "_v270_nonuple_locked", side_effect=check):
            self.assertIs(self.verify(), True)
        self.assertEqual(observed, [True])


class SuccessionWriterV271Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = LedgerBoundWitnessV270Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.writer = self.fixture.fixture
        self.assertIs(self.fixture.verify(), True)

    def advance(self, **changes):
        args = dict(self.writer.writer.args, **self.writer.writer.protection)
        for key in ("successor_catalog_digest", "enforcement_generation",
                    "enforcement_digest", "enforcement_witness_keys",
                    "enforcement_witness_signatures", "witness_generation",
                    "witness_digest", "minimum_generation", "minimum_digest",
                    "witness_keys", "witness_signatures", "roster_initial_epoch",
                    "roster_initial_pins", "roster_initial_digest", "roster_transitions",
                    "roster_minimum_epoch", "roster_minimum_digest", "roster_final_epoch",
                    "roster_final_digest"):
            args[key] = self.fixture.args[key]
        args.update(changes)
        return self.runner.advance_v271_succession_checkpoint(**args)

    def next_transition(self):
        self.writer.next_transition()
        self.fixture.args.update(final_generation=self.writer.fixture.args["final_generation"],
                                 final_digest=self.writer.fixture.args["final_digest"])

    def test_successive_rotated_witness_transactions(self):
        for generation in (4, 5, 6):
            self.assertIs(self.advance(), True)
            self.writer.assert_preserved(generation)
            self.next_transition()
            self.assertIs(self.fixture.verify(), True)
            self.fixture.args.update(self.fixture.witness(self.fixture.new,
                self.fixture.args["final_generation"], self.fixture.args["final_digest"]))
            self.assertIs(self.fixture.verify(), True)

    def test_historical_but_stale_witness_denied(self):
        self.assertIs(self.advance(), True)
        self.next_transition()
        self.assertIs(self.fixture.verify(), True)
        before = self.writer.state()
        self.assertIs(self.advance(), False)
        self.assertEqual(self.writer.state(), before)
        self.fixture.args.update(self.fixture.witness(self.fixture.new,
            self.fixture.args["final_generation"], self.fixture.args["final_digest"]))
        self.assertIs(self.advance(), True)
        self.writer.assert_preserved(5)

    def test_retired_witness_and_invalid_roster_denied(self):
        before = self.writer.state()
        retired = self.fixture.witness(self.fixture.old, self.fixture.generation, self.fixture.digest)
        self.assertIs(self.advance(**retired), False)
        for key in ("roster_initial_digest", "roster_minimum_digest", "roster_final_digest",
                    "enforcement_digest", "successor_catalog_digest"):
            with self.subTest(key=key):
                self.assertIs(self.advance(**{key: bytes(32)}), False)
                self.assertEqual(self.writer.state(), before)
        self.assertEqual(self.writer.state(), before)

    def test_signed_false_activation_denied(self):
        before = self.writer.state()
        transition, digest = self.fixture.rotation(3, bytes(32))
        self.assertIs(self.advance(roster_transitions=(transition,),
            roster_minimum_digest=digest, roster_final_digest=digest), False)
        self.assertEqual(self.writer.state(), before)

    def test_concurrent_writers_and_replay(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        barrier = Barrier(2)
        def attempt(_):
            barrier.wait(timeout=5)
            return self.advance()
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(attempt, range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        self.writer.assert_preserved(4)
        before = self.writer.state()
        self.assertIs(self.advance(), False)
        self.assertEqual(self.writer.state(), before)

    def test_postverification_rollback(self):
        before = self.writer.state()
        original = self.runner._v270_nonuple_locked
        calls = []
        def check(connection, *args, **kwargs):
            calls.append((connection, kwargs["final_generation"], connection.in_transaction))
            if len(calls) == 1:
                return original(connection, *args, **kwargs)
            self.assertEqual(connection.execute(
                "SELECT generation FROM pp_governance_checkpoint_v218").fetchone(), (4,))
            return False
        with patch.object(self.runner, "_v270_nonuple_locked", side_effect=check):
            self.assertIs(self.advance(), False)
        self.assertEqual([(g, active) for _, g, active in calls], [(3, True), (4, True)])
        self.assertIs(calls[0][0], calls[1][0])
        self.assertEqual(self.writer.state(), before)

    def test_catalog_snapshot_mismatch_rolls_back(self):
        before = self.writer.state()
        original = self.runner._v266_catalog_locked
        calls = []
        def check(connection):
            catalog = original(connection)
            calls.append(connection)
            if len(calls) == 4:
                return catalog[0], catalog[1] + b"mismatch"
            return catalog
        with patch.object(self.runner, "_v266_catalog_locked", side_effect=check):
            self.assertIs(self.advance(), False)
        self.assertEqual(len(calls), 4)
        self.assertTrue(all(c is calls[0] for c in calls))
        self.assertEqual(self.writer.state(), before)

    def test_legacy_v268_gap_remains(self):
        # Explicitly document the outstanding storage fence migration.
        self.assertIs(self.writer.advance(), True)
        self.writer.assert_preserved(4)


class SuccessionMigrationV272Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.fixture = SuccessionWriterV271Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.ledger = self.fixture.fixture
        self.writer = self.fixture.writer
        self.store = self.writer.store
        self.args = dict(self.ledger.args)
        self.gov = self.writer.fixture.fixture.keys
        self.gov_public = tuple(self.ledger.raw(key) for key in self.gov)
        self.assertEqual(tuple(self.ledger.pin(key) for key in self.gov),
                         tuple(sorted(self.args["governance_pins"])))
        with closing(sqlite3.connect(self.store.database)) as source:
            self.previous_catalog = self.runner._v266_catalog_locked(source)[1]
            self.rows = self.runner._v268_all_receipt_rows_locked(source)
            with closing(sqlite3.connect(":memory:")) as target:
                source.backup(target)
                for sql in self.runner._V272_SUCCESSION_SQL:
                    target.execute(sql)
                historical, current = self.runner._v272_catalog_locked(target)
                self.assertEqual(historical, self.previous_catalog)
                self.catalog = hashlib.sha256(current).digest()
        history = self.runner.verify_v269_witness_succession(
            registry_id=self.args["expected_registry_id"], initial_epoch=self.args["roster_initial_epoch"],
            initial_pins=self.args["roster_initial_pins"],
            expected_initial_roster_digest=self.args["roster_initial_digest"],
            transitions=self.args["roster_transitions"], governance_pins=self.args["governance_pins"],
            minimum_epoch=self.args["roster_minimum_epoch"],
            minimum_roster_digest=self.args["roster_minimum_digest"],
            expected_final_epoch=self.args["roster_final_epoch"],
            expected_final_roster_digest=self.args["roster_final_digest"])
        self.assertIsNotNone(history)
        hashes = tuple(self.runner._v261_receipt_row_digest(p, row) for p, row in
                       zip((227, 232, 236, 240, 244, 250, 256, 261, 266), self.rows))
        self.message = self.runner.v272_succession_enforcement_message(
            self.args["expected_registry_id"], self.args["final_generation"], self.args["final_digest"],
            self.args["successor_catalog_digest"], self.catalog, history[-1][0], history[-1][2],
            self.runner._v272_activation_digest(history), hashes,
            tuple(sorted(self.args["governance_pins"])), history[-1][1])
        self.signatures = tuple(key.sign(self.message) for key in self.gov)
        self.witness_signatures = tuple(key.sign(self.message) for key in self.ledger.new)
        self.receipt = (1, self.message, *self.gov_public, *self.signatures,
                        *self.args["witness_keys"], *self.witness_signatures)

    def install(self, **changes):
        args = dict(self.args, decuple_catalog_digest=self.catalog,
                    migration_keys=self.gov_public, migration_signatures=self.signatures,
                    migration_witness_signatures=self.witness_signatures)
        args.update(changes)
        return self.runner.install_v272_succession_enforcement(**args)

    def test_signed_migration_preserves_nine_receipts_and_catalog(self):
        import hashlib
        import sqlite3
        from contextlib import closing
        self.assertIs(self.install(), True)
        with closing(sqlite3.connect(self.store.database)) as db:
            historical, current = self.runner._v272_catalog_locked(db)
            self.assertEqual(historical, self.previous_catalog)
            self.assertEqual(hashlib.sha256(current).digest(), self.catalog)
            self.assertEqual(self.runner._v268_all_receipt_rows_locked(db), self.rows)
            self.assertEqual(db.execute("SELECT * FROM pp_succession_receipt_v272").fetchall(),
                             [self.receipt])
            self.assertEqual(len(db.execute(
                "SELECT name FROM sqlite_schema WHERE name GLOB 'pp_succession_v272_*'").fetchall()), 9)

    def test_every_migration_signature_required(self):
        before = self.writer.state()
        for field, signatures in (("migration_signatures", self.signatures),
                                  ("migration_witness_signatures", self.witness_signatures)):
            for index in range(2):
                bad = list(signatures)
                bad[index] = bytes(64)
                with self.subTest(field=field, index=index):
                    self.assertIs(self.install(**{field: tuple(bad)}), False)
                    self.assertEqual(self.writer.state(), before)
                    self.assertIs(self.ledger.verify(), True)

    def test_legacy_writers_frozen(self):
        self.assertIs(self.install(), True)
        before = self.writer.state()
        self.assertIs(self.writer.advance(), False)
        self.assertIs(self.fixture.advance(), False)
        self.assertEqual(self.writer.state(), before)
        self.assertEqual(self.store.sql("SELECT * FROM pp_succession_receipt_v272"), [self.receipt])

    def test_tenth_receipt_immutable(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.install(), True)
        for recursive in (0, 1):
            with closing(sqlite3.connect(self.store.database)) as db:
                db.execute("PRAGMA recursive_triggers=" + str(recursive))
                for verb in ("INSERT", "INSERT OR REPLACE", "INSERT OR IGNORE", "REPLACE"):
                    with self.subTest(recursive=recursive, verb=verb):
                        with self.assertRaises(sqlite3.IntegrityError):
                            db.execute(verb + " INTO pp_succession_receipt_v272 VALUES (?,?,?,?,?,?,?,?,?,?)",
                                       self.receipt)
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute("UPDATE pp_succession_receipt_v272 SET statement=?", (b"bad",))
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute("DELETE FROM pp_succession_receipt_v272")
                self.assertEqual(db.execute("SELECT * FROM pp_succession_receipt_v272").fetchall(),
                                 [self.receipt])

    def test_activation_digest_and_catalog_binding(self):
        before = self.writer.state()
        with patch.object(self.runner, "_v272_activation_digest", return_value=bytes(32)):
            self.assertIs(self.install(), False)
        self.assertIs(self.install(decuple_catalog_digest=bytes(32)), False)
        transition, digest = self.ledger.rotation(3, bytes(32))
        self.assertIs(self.install(roster_transitions=(transition,),
            roster_minimum_digest=digest, roster_final_digest=digest), False)
        self.assertEqual(self.writer.state(), before)
        self.assertIs(self.ledger.verify(), True)

    def test_postcheck_failure_rolls_back_schema_and_receipt(self):
        before = self.writer.state()
        with patch.object(self.runner, "_v272_catalog_locked", side_effect=ValueError("injected")) as check:
            self.assertIs(self.install(), False)
        check.assert_called_once()
        self.assertEqual(self.writer.state(), before)
        self.assertIs(self.ledger.verify(), True)

    def test_concurrent_migration_and_replay(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        barrier = Barrier(2)
        def attempt(_):
            barrier.wait(timeout=5)
            return self.install()
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(attempt, range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        before = self.writer.state()
        self.assertIs(self.install(), False)
        self.assertEqual(self.writer.state(), before)
        self.assertEqual(self.store.sql("SELECT * FROM pp_succession_receipt_v272"), [self.receipt])

    def test_storage_fence_rejects_both_old_capabilities(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.install(), True)
        before = self.writer.state()
        with closing(sqlite3.connect(self.store.database)) as db:
            db.create_function("pp_v254_writer", 0, lambda: 1)
            db.create_function("pp_v266_writer", 0, lambda: 1)
            for statement in (
                    "UPDATE pp_governance_checkpoint_v218 SET generation=generation",
                    "DELETE FROM pp_governance_checkpoint_v218"):
                with self.subTest(statement=statement):
                    with self.assertRaises(sqlite3.DatabaseError):
                        db.execute(statement)
        self.assertEqual(self.writer.state(), before)


class DecupleSnapshotV273Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = SuccessionMigrationV272Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.store = self.fixture.store
        self.assertIs(self.fixture.install(), True)
        self.args = dict(self.fixture.args, decuple_catalog_digest=self.fixture.catalog,
            migration_generation_v272=self.fixture.args["final_generation"],
            migration_digest_v272=self.fixture.args["final_digest"],
            migration_roster_epoch=self.fixture.args["roster_final_epoch"])

    def verify(self, **changes):
        return self.runner.verify_v273_decuple_snapshot(**dict(self.args, **changes))

    def test_valid_decuple_snapshot_no_mutation(self):
        before = self.fixture.writer.state()
        self.assertIs(self.verify(), True)
        self.assertEqual(self.fixture.writer.state(), before)
        self.assertEqual(self.store.sql("SELECT * FROM pp_succession_receipt_v272"),
                         [self.fixture.receipt])
        self.assertIs(self.fixture.ledger.verify(), False)

    def test_each_of_nine_storage_triggers_required(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.verify(), True)
        definitions = [sql for sql in self.runner._V272_SUCCESSION_SQL
                       if sql.startswith("CREATE TRIGGER ")]
        self.assertEqual(len(definitions), 9)
        with closing(sqlite3.connect(self.store.database)) as db:
            for sql in definitions:
                name = sql.split()[2]
                with self.subTest(trigger=name):
                    db.execute("DROP TRIGGER " + name)
                    db.commit()
                    self.assertIs(self.verify(), False)
                    db.execute(sql)
                    db.commit()
                    self.assertIs(self.verify(), True)

    def test_each_migration_signature_and_key_required(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.verify(), True)
        guards = [sql for sql in self.runner._V272_SUCCESSION_SQL
                  if sql.startswith("CREATE TRIGGER ") and
                  " ON pp_succession_receipt_v272 " in sql]
        self.assertEqual(len(guards), 3)
        row = self.fixture.receipt
        with closing(sqlite3.connect(self.store.database)) as db:
            def replace(value):
                for sql in guards:
                    db.execute("DROP TRIGGER " + sql.split()[2])
                db.execute("DELETE FROM pp_succession_receipt_v272")
                db.execute("INSERT INTO pp_succession_receipt_v272 VALUES (?,?,?,?,?,?,?,?,?,?)", value)
                for sql in guards:
                    db.execute(sql)
                db.commit()
            for index in range(2, 10):
                with self.subTest(index=index):
                    bad = list(row)
                    bad[index] = bytes(len(bad[index]))
                    replace(tuple(bad))
                    self.assertIs(self.verify(), False)
                    replace(row)
                    self.assertIs(self.verify(), True)

    def test_missing_and_corrupted_tenth_receipt(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.verify(), True)
        guards = [sql for sql in self.runner._V272_SUCCESSION_SQL
                  if sql.startswith("CREATE TRIGGER ") and
                  " ON pp_succession_receipt_v272 " in sql]
        with closing(sqlite3.connect(self.store.database)) as db:
            for sql in guards:
                db.execute("DROP TRIGGER " + sql.split()[2])
            db.execute("DELETE FROM pp_succession_receipt_v272")
            for sql in guards:
                db.execute(sql)
            db.commit()
            self.assertIs(self.verify(), False)
            row = self.fixture.receipt
            db.execute("INSERT INTO pp_succession_receipt_v272 VALUES (?,?,?,?,?,?,?,?,?,?)",
                       (row[0], row[1] + b"bad", *row[2:]))
            db.commit()
            self.assertIs(self.verify(), False)

    def test_external_catalog_checkpoint_and_roster_anchors(self):
        self.assertIs(self.verify(), True)
        for key in ("decuple_catalog_digest", "successor_catalog_digest",
                    "migration_digest_v272", "minimum_digest", "roster_initial_digest",
                    "roster_minimum_digest", "roster_final_digest"):
            with self.subTest(key=key):
                self.assertIs(self.verify(**{key: bytes(32)}), False)
        for key in ("migration_generation_v272", "migration_roster_epoch"):
            for value in (True, 0, self.args[key] + 1):
                with self.subTest(key=key, value=value):
                    self.assertIs(self.verify(**{key: value}), False)

    def test_activation_history_binding_independent_of_roster_digest(self):
        self.assertIs(self.verify(), True)
        original = self.runner._v272_activation_digest
        observed = []
        def check(history):
            observed.append(history)
            return bytes(32)
        with patch.object(self.runner, "_v272_activation_digest", side_effect=check):
            self.assertIs(self.verify(), False)
        self.assertEqual(len(observed), 1)
        self.assertEqual(observed[0][-1][0], self.args["migration_roster_epoch"])
        self.assertEqual(observed[0][-1][3], self.args["migration_generation_v272"])
        self.assertNotEqual(original(observed[0]), bytes(32))
        self.assertIs(self.verify(), True)

    def test_pre_migration_copy_denied(self):
        import sqlite3
        from pathlib import Path
        from contextlib import closing
        restored = Path(self.store.database).with_name("v273-pre-migration.sqlite")
        with closing(sqlite3.connect(self.store.database)) as source:
            with closing(sqlite3.connect(restored)) as target:
                source.backup(target)
                for sql in reversed(self.runner._V272_SUCCESSION_SQL):
                    if sql.startswith("CREATE TRIGGER "):
                        target.execute("DROP TRIGGER " + sql.split()[2])
                target.execute("DROP TABLE pp_succession_receipt_v272")
                target.commit()
        self.assertIs(self.fixture.ledger.verify(database=str(restored)), True)
        self.assertIs(self.verify(database=str(restored)), False)
        self.assertIs(self.verify(), True)

    def test_read_only_snapshot_transaction(self):
        import sqlite3
        original = self.runner._v273_decuple_locked
        observed = []
        def check(connection, *args, **kwargs):
            self.assertTrue(connection.in_transaction)
            self.assertEqual(connection.execute("PRAGMA query_only").fetchone(), (1,))
            self.assertEqual(connection.execute("PRAGMA trusted_schema").fetchone(), (0,))
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute("CREATE TABLE forbidden_v273 (x INTEGER)")
            observed.append(True)
            return original(connection, *args, **kwargs)
        with patch.object(self.runner, "_v273_decuple_locked", side_effect=check):
            self.assertIs(self.verify(), True)
        self.assertEqual(observed, [True])


class DecupleWriterV274Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = DecupleSnapshotV273Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.migration = self.fixture.fixture
        self.writer = self.migration.writer
        self.ledger = self.migration.ledger
        self.store = self.fixture.store
        self.assertIs(self.fixture.verify(), True)

    def advance(self, **changes):
        args = dict(self.writer.writer.args, **self.writer.writer.protection)
        for key in ("successor_catalog_digest", "enforcement_generation",
                    "enforcement_digest", "enforcement_witness_keys",
                    "enforcement_witness_signatures", "witness_generation",
                    "witness_digest", "minimum_generation", "minimum_digest",
                    "witness_keys", "witness_signatures", "roster_initial_epoch",
                    "roster_initial_pins", "roster_initial_digest", "roster_transitions",
                    "roster_minimum_epoch", "roster_minimum_digest", "roster_final_epoch",
                    "roster_final_digest", "decuple_catalog_digest",
                    "migration_generation_v272", "migration_digest_v272",
                    "migration_roster_epoch"):
            args[key] = self.fixture.args[key]
        args.update(changes)
        return self.runner.advance_v274_decuple_checkpoint(**args)

    def state(self):
        return (self.writer.state(), self.store.sql(
            "SELECT * FROM pp_succession_receipt_v272"))

    def assert_preserved(self, generation):
        import sqlite3
        from contextlib import closing
        self.writer.assert_preserved(generation)
        with closing(sqlite3.connect(self.store.database)) as db:
            self.assertEqual(self.runner._v274_all_receipt_rows_locked(db),
                             self.migration.rows + (self.migration.receipt,))

    def next_transition(self):
        self.writer.next_transition()
        self.fixture.args.update(final_generation=self.writer.fixture.args["final_generation"],
                                 final_digest=self.writer.fixture.args["final_digest"])

    def refresh_witness(self):
        self.fixture.args.update(self.ledger.witness(self.ledger.new,
            self.fixture.args["final_generation"], self.fixture.args["final_digest"]))

    def test_three_successive_decuple_transactions(self):
        for generation in (4, 5, 6):
            self.assertIs(self.advance(), True)
            self.assert_preserved(generation)
            self.next_transition()
            self.assertIs(self.fixture.verify(), True)
            self.refresh_witness()
            self.assertIs(self.fixture.verify(), True)

    def test_stale_witness_and_replay_denied(self):
        self.assertIs(self.advance(), True)
        before = self.state()
        self.assertIs(self.advance(), False)
        self.next_transition()
        self.assertIs(self.fixture.verify(), True)
        self.assertIs(self.advance(), False)
        self.assertEqual(self.state(), before)
        self.refresh_witness()
        self.assertIs(self.advance(), True)
        self.assert_preserved(5)

    def test_concurrent_writers(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        barrier = Barrier(2)
        def attempt(_):
            barrier.wait(timeout=5)
            return self.advance()
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(attempt, range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        self.assert_preserved(4)

    def test_postverification_rollback(self):
        before = self.state()
        original = self.runner._v273_decuple_locked
        calls = []
        def check(connection, *args, **kwargs):
            calls.append((connection, kwargs["final_generation"], connection.in_transaction))
            if len(calls) == 1:
                return original(connection, *args, **kwargs)
            self.assertEqual(connection.execute(
                "SELECT generation FROM pp_governance_checkpoint_v218").fetchone(), (4,))
            return False
        with patch.object(self.runner, "_v273_decuple_locked", side_effect=check):
            self.assertIs(self.advance(), False)
        self.assertEqual([(g, active) for _, g, active in calls], [(3, True), (4, True)])
        self.assertIs(calls[0][0], calls[1][0])
        self.assertEqual(self.state(), before)
        self.assertIs(self.fixture.verify(), True)

    def test_tenth_receipt_snapshot_mismatch_rolls_back(self):
        before = self.state()
        original = self.runner._v274_all_receipt_rows_locked
        calls = []
        def check(connection):
            rows = original(connection)
            calls.append(connection)
            if len(calls) == 2:
                return rows[:-1] + (rows[-1][:-1] + (bytes(64),),)
            return rows
        with patch.object(self.runner, "_v274_all_receipt_rows_locked", side_effect=check):
            self.assertIs(self.advance(), False)
        self.assertEqual(len(calls), 2)
        self.assertIs(calls[0], calls[1])
        self.assertEqual(self.state(), before)

    def test_catalog_snapshot_mismatch_rolls_back(self):
        before = self.state()
        original = self.runner._v272_catalog_locked
        calls = []
        def check(connection):
            catalog = original(connection)
            calls.append(connection)
            if len(calls) == 4:
                return catalog[0], catalog[1] + b"mismatch"
            return catalog
        with patch.object(self.runner, "_v272_catalog_locked", side_effect=check):
            self.assertIs(self.advance(), False)
        self.assertEqual(len(calls), 4)
        self.assertTrue(all(c is calls[0] for c in calls))
        self.assertEqual(self.state(), before)

    def test_invalid_migration_anchors_and_legacy_writers(self):
        before = self.state()
        for key in ("decuple_catalog_digest", "migration_digest_v272", "roster_final_digest"):
            with self.subTest(key=key):
                self.assertIs(self.advance(**{key: bytes(32)}), False)
                self.assertEqual(self.state(), before)
        self.assertIs(self.advance(migration_roster_epoch=True), False)
        self.assertIs(self.writer.advance(), False)
        self.assertIs(self.migration.fixture.advance(), False)
        self.assertEqual(self.state(), before)
        self.assertIs(self.advance(), True)
        self.assert_preserved(4)

    def test_triple_capability_lifecycle(self):
        import sqlite3
        from contextlib import closing
        original_connect = sqlite3.connect
        events = []
        names = ("pp_v254_writer", "pp_v266_writer", "pp_v272_writer")
        class ObservedConnection(sqlite3.Connection):
            def create_function(self, name, count, function, **kwargs):
                if name in names:
                    events.append((name, function is not None, self.in_transaction))
                return super().create_function(name, count, function, **kwargs)
            def commit(self):
                events.append(("commit", False, self.in_transaction))
                return super().commit()
        def connect(*args, **kwargs):
            return original_connect(*args, factory=ObservedConnection, **kwargs)
        original_verify = self.runner._v273_decuple_locked
        def verify(connection, *args, **kwargs):
            generation = kwargs["final_generation"]
            events.append(("verify", generation, connection.in_transaction))
            for name in names:
                if generation == 3:
                    with self.assertRaises(sqlite3.OperationalError):
                        connection.execute("SELECT " + name + "()")
                else:
                    self.assertEqual(connection.execute("SELECT " + name + "()").fetchone(), (1,))
            return original_verify(connection, *args, **kwargs)
        with patch.object(self.runner.sqlite3, "connect", side_effect=connect):
            with patch.object(self.runner, "_v273_decuple_locked", side_effect=verify):
                self.assertIs(self.advance(), True)
        self.assertEqual(events, [
            ("verify", 3, True),
            ("pp_v254_writer", True, True),
            ("pp_v266_writer", True, True),
            ("pp_v272_writer", True, True),
            ("verify", 4, True),
            ("pp_v272_writer", False, True),
            ("pp_v266_writer", False, True),
            ("pp_v254_writer", False, True),
            ("commit", False, True)])
        with closing(original_connect(self.store.database)) as db:
            for name in names:
                with self.assertRaises(sqlite3.OperationalError):
                    db.execute("SELECT " + name + "()")
        self.assert_preserved(4)


class PublicationV275Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        self.fixture = DecupleWriterV274Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.ledger = self.fixture.ledger
        self.store = self.fixture.store
        self.previous_generation = self.fixture.fixture.args["final_generation"]
        self.previous_checkpoint = self.fixture.fixture.args["final_digest"]
        self.previous_publication = hashlib.sha256(b"synthetic external publication root").digest()
        self.advance_checkpoint()

    def advance_checkpoint(self):
        self.assertIs(self.fixture.advance(), True)
        self.fixture.next_transition()
        self.fixture.refresh_witness()
        self.assertIs(self.fixture.fixture.verify(), True)
        self.args = dict(self.fixture.fixture.args)
        self.publication = self.signed_publication()

    def signed_publication(self, *, keys=None, previous=None, hashes=None, activation=None):
        import sqlite3
        from contextlib import closing
        keys = self.ledger.new if keys is None else keys
        previous = self.previous_publication if previous is None else previous
        pins = tuple(self.ledger.pin(key) for key in keys)
        public = tuple(self.ledger.raw(key) for key in keys)
        history = self.runner.verify_v269_witness_succession(
            registry_id=self.args["expected_registry_id"], initial_epoch=self.args["roster_initial_epoch"],
            initial_pins=self.args["roster_initial_pins"],
            expected_initial_roster_digest=self.args["roster_initial_digest"],
            transitions=self.args["roster_transitions"], governance_pins=self.args["governance_pins"],
            minimum_epoch=self.args["roster_minimum_epoch"],
            minimum_roster_digest=self.args["roster_minimum_digest"],
            expected_final_epoch=self.args["roster_final_epoch"],
            expected_final_roster_digest=self.args["roster_final_digest"])
        self.assertIsNotNone(history)
        if hashes is None:
            with closing(sqlite3.connect(self.store.database)) as db:
                rows = self.runner._v274_all_receipt_rows_locked(db)
            hashes = tuple(self.runner._v261_receipt_row_digest(p, row) for p, row in
                           zip((227, 232, 236, 240, 244, 250, 256, 261, 266, 272), rows))
        activation = self.runner._v272_activation_digest(history) if activation is None else activation
        message = self.runner.v275_publication_message(
            self.args["expected_registry_id"], self.args["final_generation"], self.args["final_digest"],
            self.args["decuple_catalog_digest"], history[-1][0], history[-1][2],
            activation, hashes, pins, previous)
        signatures = tuple(key.sign(message) for key in keys)
        return dict(publication_keys=public, publication_signatures=signatures,
            previous_publication_digest=previous,
            expected_publication_digest=self.runner.v275_publication_receipt_digest(
                message, public, signatures),
            external_previous_generation=self.previous_generation,
            external_previous_checkpoint_digest=self.previous_checkpoint)

    def verify(self, **changes):
        args = dict(self.args, **self.publication)
        args.update(changes)
        return self.runner.verify_v275_checkpoint_publication(**args)

    def test_three_successive_publications(self):
        for generation in (4, 5, 6):
            self.assertEqual(self.args["final_generation"], generation)
            before = self.fixture.state()
            self.assertIs(self.verify(), True)
            self.assertEqual(self.fixture.state(), before)
            self.fixture.assert_preserved(generation)
            if generation < 6:
                self.previous_generation = generation
                self.previous_checkpoint = self.args["final_digest"]
                self.previous_publication = self.publication["expected_publication_digest"]
                self.advance_checkpoint()

    def test_each_publication_signature_and_key_required(self):
        self.assertIs(self.verify(), True)
        for field in ("publication_signatures", "publication_keys"):
            for index in range(2):
                bad = list(self.publication[field])
                bad[index] = bytes(len(bad[index]))
                with self.subTest(field=field, index=index):
                    self.assertIs(self.verify(**{field: tuple(bad)}), False)

    def test_external_anchor_and_generation_binding(self):
        self.assertIs(self.verify(), True)
        for field in ("previous_publication_digest", "expected_publication_digest",
                      "external_previous_checkpoint_digest", "decuple_catalog_digest"):
            with self.subTest(field=field):
                self.assertIs(self.verify(**{field: bytes(32)}), False)
        for generation in (True, 2, 4, 5):
            self.assertIs(self.verify(external_previous_generation=generation), False)

    def test_signed_conflicting_publication_against_independent_anchor(self):
        import hashlib
        alternate = self.signed_publication(previous=hashlib.sha256(b"alternate").digest())
        self.assertIs(self.verify(**alternate), True)
        alternate["previous_publication_digest"] = self.previous_publication
        self.assertIs(self.verify(**alternate), False)
        self.assertIs(self.verify(), True)

    def test_retired_publication_keys_denied(self):
        self.assertIs(self.verify(), True)
        self.assertIs(self.verify(**self.signed_publication(keys=self.ledger.old)), False)

    def test_all_ten_receipt_hashes_and_activation_bound(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.verify(), True)
        with closing(sqlite3.connect(self.store.database)) as db:
            rows = self.runner._v274_all_receipt_rows_locked(db)
        hashes = tuple(self.runner._v261_receipt_row_digest(p, row) for p, row in
                       zip((227, 232, 236, 240, 244, 250, 256, 261, 266, 272), rows))
        for index in range(10):
            bad = list(hashes)
            bad[index] = bytes(32)
            with self.subTest(receipt=index):
                self.assertIs(self.verify(**self.signed_publication(hashes=tuple(bad))), False)
        self.assertIs(self.verify(**self.signed_publication(activation=bytes(32))), False)

    def test_replay_and_restored_database_against_new_external_floor(self):
        import sqlite3
        from pathlib import Path
        from contextlib import closing
        old_args, old_publication = dict(self.args), dict(self.publication)
        restored = Path(self.store.database).with_name("v275-old-publication.sqlite")
        with closing(sqlite3.connect(self.store.database)) as source:
            with closing(sqlite3.connect(restored)) as target:
                source.backup(target)
        self.previous_generation = self.args["final_generation"]
        self.previous_checkpoint = self.args["final_digest"]
        self.previous_publication = self.publication["expected_publication_digest"]
        self.advance_checkpoint()
        self.assertIs(self.verify(), True)
        self.assertIs(self.verify(database=str(restored)), False)
        self.assertIs(self.verify(**old_publication), False)
        self.assertIs(self.runner.verify_v275_checkpoint_publication(
            **dict(old_args, **old_publication, database=str(restored))), True)
        self.assertIs(self.verify(database=str(restored), **old_publication), False)

    def test_read_only_snapshot_transaction(self):
        import sqlite3
        original = self.runner._v273_decuple_locked
        observed = []
        def check(connection, *args, **kwargs):
            self.assertTrue(connection.in_transaction)
            self.assertEqual(connection.execute("PRAGMA query_only").fetchone(), (1,))
            self.assertEqual(connection.execute("PRAGMA trusted_schema").fetchone(), (0,))
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute("CREATE TABLE forbidden_v275 (x INTEGER)")
            observed.append(True)
            return original(connection, *args, **kwargs)
        with patch.object(self.runner, "_v273_decuple_locked", side_effect=check):
            self.assertIs(self.verify(), True)
        self.assertEqual(observed, [True])



class PublicationLedgerV276Tests(unittest.TestCase):
    """Synthetic custody regressions using real signed decuple publications."""

    def setUp(self):
        self.fixture = PublicationV275Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.path = str(Path(self.fixture.store.database).with_name("v276-custody.sqlite"))
        self.registry = self.fixture.args["expected_registry_id"]
        self.root = (self.fixture.previous_generation, self.fixture.previous_checkpoint,
                     self.fixture.previous_publication)
        self.assertIs(self.runner.initialize_v276_publication_ledger(
            self.path, registry=self.registry, generation=self.root[0],
            checkpoint=self.root[1], publication=self.root[2]), True)
        self.assertIs(self.audit(self.root), True)

    def audit(self, head, path=None):
        return self.runner.verify_v276_publication_ledger(
            self.path if path is None else path, registry=self.registry,
            trusted_root=self.root, expected_head=head)

    def current(self):
        return (self.fixture.args["final_generation"], self.fixture.args["final_digest"],
                self.fixture.publication["expected_publication_digest"])

    def arguments(self, **changes):
        args = dict(self.fixture.args, **self.fixture.publication)
        args.update(ledger=self.path, trusted_root=self.root)
        args.update(changes)
        return args

    def append(self, **changes):
        return self.runner.append_v276_publication(**self.arguments(**changes))

    def advance(self):
        (self.fixture.previous_generation, self.fixture.previous_checkpoint,
         self.fixture.previous_publication) = self.current()
        self.fixture.advance_checkpoint()

    def snapshot(self):
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.path)) as db:
            return tuple(tuple(db.execute("SELECT * FROM " + table + " ORDER BY 1"))
                         for table in ("publication_root", "publication_head", "publication_history"))

    def test_three_publications_reopen_and_preserve_history(self):
        for index in range(3):
            previous = self.snapshot()
            head = self.current()
            self.assertIs(self.append(), True)
            self.assertIs(self.audit(head), True)
            self.assertEqual(self.snapshot()[0], previous[0])
            self.assertEqual(self.snapshot()[2][:-1], previous[2])
            self.assertEqual(len(self.snapshot()[2]), index + 1)
            if index < 2:
                self.advance()

    def test_replay_conflict_and_reinitialization_leave_state_unchanged(self):
        self.assertIs(self.append(), True)
        state = self.snapshot()
        self.assertIs(self.append(), False)
        alternate = self.fixture.signed_publication(previous=hashlib.sha256(b"fork").digest())
        self.assertIs(self.append(**alternate), False)
        self.assertIs(self.runner.initialize_v276_publication_ledger(
            self.path, registry=self.registry, generation=self.root[0],
            checkpoint=self.root[1], publication=self.root[2]), False)
        self.assertEqual(self.snapshot(), state)
        self.assertIs(self.audit(self.current()), True)

    def test_concurrent_replay_only_one_writer_commits(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        barrier = Barrier(2, timeout=10)
        args = self.arguments()
        def submit():
            barrier.wait()
            return self.runner.append_v276_publication(**args)
        with ThreadPoolExecutor(max_workers=2) as pool:
            first, second = pool.submit(submit), pool.submit(submit)
            results = (first.result(timeout=30), second.result(timeout=30))
        self.assertEqual(sorted(results), [False, True])
        self.assertEqual(len(self.snapshot()[2]), 1)
        self.assertIs(self.audit(self.current()), True)

    def test_failed_post_write_audit_rolls_back_both_rows(self):
        before = self.snapshot()
        original = self.runner._v276_audit_locked
        calls = []
        def reject_successor(db, registry, root, head):
            calls.append(head)
            if head == self.current():
                self.assertEqual(db.execute("SELECT COUNT(*) FROM publication_history").fetchone(), (1,))
                self.assertEqual(db.execute("SELECT generation FROM publication_head").fetchone(), (head[0],))
                return False
            return original(db, registry, root, head)
        with patch.object(self.runner, "_v276_audit_locked", side_effect=reject_successor):
            self.assertIs(self.append(), False)
        self.assertEqual(calls, [self.root, self.current()])
        self.assertEqual(self.snapshot(), before)
        self.assertIs(self.audit(self.root), True)
        self.assertIs(self.append(), True)

    def test_immutable_root_and_history_reject_update_delete_replace(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.append(), True)
        before = self.snapshot()
        with closing(sqlite3.connect(self.path)) as db:
            for table, field in (("publication_root", "generation"),
                                 ("publication_history", "generation")):
                for sql in ("UPDATE " + table + " SET " + field + "=" + field,
                            "DELETE FROM " + table,
                            "INSERT OR REPLACE INTO " + table + " SELECT * FROM " + table):
                    with self.subTest(sql=sql):
                        with self.assertRaises(sqlite3.IntegrityError):
                            db.execute(sql)
                        db.rollback()
        self.assertEqual(self.snapshot(), before)
        self.assertIs(self.audit(self.current()), True)

    def test_restored_ledger_rejected_against_new_external_head(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.append(), True)
        old = self.current()
        restored = str(Path(self.path).with_name("v276-restored.sqlite"))
        with closing(sqlite3.connect(self.path)) as source:
            with closing(sqlite3.connect(restored)) as target:
                source.backup(target)
        self.advance()
        self.assertIs(self.append(), True)
        self.assertIs(self.audit(self.current(), restored), False)
        self.assertIs(self.audit(old, restored), True)
        self.assertIs(self.audit(self.current()), True)

    def test_same_database_and_invalid_signature_are_rejected(self):
        before = self.snapshot()
        self.assertIs(self.append(ledger=self.fixture.store.database), False)
        keys = self.fixture.publication["publication_signatures"]
        self.assertIs(self.append(publication_signatures=(bytes(64), keys[1])), False)
        self.assertEqual(self.snapshot(), before)
        self.assertIs(self.audit(self.root), True)

    def test_interrupted_sqlite_writer_recovers_uncommitted_head_and_history(self):
        import subprocess
        import sys
        before = self.snapshot()
        self.assertIs(self.append(), True)
        row = self.snapshot()[2][0]
        # Use a second ledger at the original root, and kill a real SQLite
        # transaction after inserting the authentic receipt and updating its head.
        crash_path = str(Path(self.path).with_name("v276-crash.sqlite"))
        self.assertIs(self.runner.initialize_v276_publication_ledger(
            crash_path, registry=self.registry, generation=self.root[0],
            checkpoint=self.root[1], publication=self.root[2]), True)
        program = ("import os, sqlite3, sys, ast\n"
                   "db=sqlite3.connect(sys.argv[1], isolation_level=None)\n"
                   "row=ast.literal_eval(sys.argv[2])\n"
                   "db.execute('PRAGMA synchronous=FULL')\n"
                   "db.execute('BEGIN IMMEDIATE')\n"
                   "db.execute('INSERT INTO publication_history VALUES (?,?,?,?,?,?,?,?,?)', row)\n"
                   "db.execute('UPDATE publication_head SET generation=?,checkpoint=?,publication=?', (row[0],row[1],row[3]))\n"
                   "os._exit(73)\n")
        result = subprocess.run([sys.executable, "-c", program, crash_path, repr(row)],
                                capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 73, result.stderr)
        self.assertIs(self.audit(self.root, crash_path), True)
        self.assertIs(self.audit(self.current(), crash_path), False)
        self.assertIs(self.append(ledger=crash_path), True)
        self.assertIs(self.audit(self.current(), crash_path), True)
        self.assertEqual(before[2], ())



class PublicationAuthorityV277Tests(unittest.TestCase):
    def setUp(self):
        self.custody = PublicationLedgerV276Tests()
        self.custody.setUp()
        self.addCleanup(self.custody.doCleanups)
        self.runner = self.custody.runner
        a = self.custody.fixture.args
        self.roster = dict(initial_epoch=a["roster_initial_epoch"],
                           initial_pins=a["roster_initial_pins"],
                           initial_roster_digest=a["roster_initial_digest"],
                           transitions=a["roster_transitions"],
                           governance_pins=a["governance_pins"],
                           minimum_epoch=a["roster_minimum_epoch"],
                           minimum_roster_digest=a["roster_minimum_digest"],
                           final_epoch=a["roster_final_epoch"],
                           final_roster_digest=a["roster_final_digest"])
        history = self.runner.verify_v269_witness_succession(
            registry_id=self.custody.registry,
            initial_epoch=self.roster["initial_epoch"],
            initial_pins=self.roster["initial_pins"],
            expected_initial_roster_digest=self.roster["initial_roster_digest"],
            transitions=self.roster["transitions"],
            governance_pins=self.roster["governance_pins"],
            minimum_epoch=self.roster["minimum_epoch"],
            minimum_roster_digest=self.roster["minimum_roster_digest"],
            expected_final_epoch=self.roster["final_epoch"],
            expected_final_roster_digest=self.roster["final_roster_digest"])
        self.assertIsNotNone(history)
        self.root_activation = self.runner._v272_activation_digest(
            tuple(e for e in history if e[3] <= self.custody.root[0]))
        self.final_activation = self.runner._v272_activation_digest(history)

    def verify(self, head, **changes):
        args = dict(self.roster, ledger=self.custody.path,
                    registry=self.custody.registry, trusted_root=self.custody.root,
                    expected_head=head, root_activation_digest=self.root_activation,
                    expected_activation_digest=self.final_activation)
        args.update(changes)
        return self.runner.verify_v277_publication_authority(**args)

    def test_authentic_three_publications_and_read_only_audit(self):
        for i in range(3):
            self.assertIs(self.custody.append(), True)
            before = self.custody.snapshot()
            self.assertIs(self.verify(self.custody.current()), True)
            self.assertEqual(self.custody.snapshot(), before)
            if i < 2:
                self.custody.advance()

    def test_independent_activation_and_roster_anchors_required(self):
        self.assertIs(self.custody.append(), True)
        head = self.custody.current()
        self.assertIs(self.verify(head), True)
        for field in ("root_activation_digest", "expected_activation_digest",
                      "initial_roster_digest", "minimum_roster_digest", "final_roster_digest"):
            with self.subTest(field=field):
                self.assertIs(self.verify(head, **{field: bytes(32)}), False)
        self.assertIs(self.verify(head, final_epoch=True), False)

    def test_truncated_or_modified_succession_denied(self):
        self.assertIs(self.custody.append(), True)
        head = self.custody.current()
        transitions = self.roster["transitions"]
        self.assertTrue(transitions)
        self.assertIs(self.verify(head, transitions=transitions[:-1]), False)
        transition = list(transitions[0])
        transition[4] = (bytes(64), transition[4][1])
        self.assertIs(self.verify(head, transitions=(tuple(transition),) + transitions[1:]), False)

    def forged_receipt(self, *, retired=False, alter_activation=False, alter_epoch=False):
        import json
        import sqlite3
        from contextlib import closing
        self.assertIs(self.custody.append(), True)
        row = self.custody.snapshot()[2][0]
        domain = b"PALACO-PP:CHECKPOINT-PUBLICATION:v275\x00"
        value = json.loads(row[4][len(domain):])
        fixture = self.custody.fixture
        keys = fixture.ledger.old if retired else fixture.ledger.new
        public = tuple(fixture.ledger.raw(k) for k in keys)
        pins = tuple(hashlib.sha256(k).digest() for k in public)
        digests = tuple(bytes.fromhex(d) for d in value[3])
        message = self.runner.v275_publication_message(
            value[0], row[0], row[1], digests[1],
            value[2] + 1 if alter_epoch else value[2], digests[2],
            bytes(32) if alter_activation else digests[3],
            digests[5:15], pins, row[2])
        signatures = tuple(k.sign(message) for k in keys)
        digest = self.runner.v275_publication_receipt_digest(message, public, signatures)
        forged = str(Path(self.custody.path).with_name("v277-forged.sqlite"))
        root = self.custody.root
        self.assertIs(self.runner.initialize_v276_publication_ledger(
            forged, registry=self.custody.registry, generation=root[0],
            checkpoint=root[1], publication=root[2]), True)
        # Model storage replacement with an externally supplied forged head.
        # This deliberately bypasses v276 admission, not its read-only audit.
        with closing(sqlite3.connect(forged)) as db:
            with db:
                db.execute("INSERT INTO publication_history VALUES (?,?,?,?,?,?,?,?,?)",
                           (*row[:3], digest, message, *public, *signatures))
                db.execute("UPDATE publication_head SET generation=?,checkpoint=?,publication=?",
                           (row[0], row[1], digest))
        return forged, (row[0], row[1], digest)

    def test_retired_keys_valid_signatures_not_historical_authority(self):
        forged, head = self.forged_receipt(retired=True)
        self.assertIs(self.custody.audit(head, forged), True)
        self.assertIs(self.verify(head, ledger=forged), False)

    def test_signed_false_activation_digest_denied(self):
        forged, head = self.forged_receipt(alter_activation=True)
        self.assertIs(self.custody.audit(head, forged), True)
        self.assertIs(self.verify(head, ledger=forged), False)

    def test_signed_false_epoch_denied(self):
        forged, head = self.forged_receipt(alter_epoch=True)
        self.assertIs(self.custody.audit(head, forged), True)
        self.assertIs(self.verify(head, ledger=forged), False)

    def test_stale_head_and_wrong_registry_denied(self):
        self.assertIs(self.custody.append(), True)
        head = self.custody.current()
        self.assertIs(self.verify(head), True)
        self.assertIs(self.verify(self.custody.root), False)
        self.assertIs(self.verify(head, registry="wrong-registry"), False)



class MandatoryPublicationAuthorityV278Tests(unittest.TestCase):
    def setUp(self):
        self.authority = PublicationAuthorityV277Tests()
        self.authority.setUp()
        self.addCleanup(self.authority.doCleanups)
        self.custody = self.authority.custody
        self.runner = self.custody.runner
        self.assertIs(self.custody.append(), True)
        self.head = self.custody.current()

    def audit_args(self, **changes):
        args = dict(self.custody.fixture.args)
        args.update(ledger=self.custody.path, registry=self.custody.registry,
                    trusted_root=self.custody.root, expected_head=self.head,
                    root_activation_digest=self.authority.root_activation,
                    expected_activation_digest=self.authority.final_activation)
        args.update(changes)
        return args

    def seal(self, **changes):
        return self.runner.seal_v278_publication_ledger(**self.audit_args(**changes))

    def verify(self, **changes):
        return self.runner.verify_v278_publication_ledger(**self.audit_args(**changes))

    def append(self, **changes):
        args = self.custody.arguments(
            root_activation_digest=self.authority.root_activation,
            previous_activation_digest=self.authority.final_activation,
            expected_activation_digest=self.authority.final_activation)
        args.update(changes)
        return self.runner.append_v278_publication(**args)

    def test_seal_preserves_history_and_disables_legacy_admission(self):
        before = self.custody.snapshot()
        self.assertIs(self.verify(), False)
        self.assertIs(self.seal(), True)
        self.assertEqual(self.custody.snapshot(), before)
        self.assertIs(self.verify(), True)
        self.assertIs(self.seal(), False)
        self.custody.advance()
        self.assertIs(self.custody.append(), False)
        self.assertEqual(self.custody.snapshot(), before)
        self.assertIs(self.append(), True)
        self.head = self.custody.current()
        self.assertIs(self.verify(), True)
        self.assertEqual(self.custody.snapshot()[2][:-1], before[2])

    def test_unsealed_ledger_cannot_use_new_writer(self):
        before = self.custody.snapshot()
        self.custody.advance()
        self.assertIs(self.append(), False)
        self.assertEqual(self.custody.snapshot(), before)

    def test_invalid_activation_anchors_reject_and_roll_back(self):
        self.assertIs(self.seal(root_activation_digest=bytes(32)), False)
        self.assertIs(self.seal(), True)
        self.custody.advance()
        before = self.custody.snapshot()
        for field in ("root_activation_digest", "previous_activation_digest",
                      "expected_activation_digest"):
            with self.subTest(field=field):
                self.assertIs(self.append(**{field: bytes(32)}), False)
                self.assertEqual(self.custody.snapshot(), before)
                self.assertIs(self.verify(), True)
        self.assertIs(self.append(), True)

    def test_migration_postcheck_failure_rolls_back_catalog(self):
        original = self.runner._v278_audit_locked
        def reject(*args, **kwargs):
            if kwargs["sealed"]:
                return False
            return original(*args, **kwargs)
        before = self.custody.snapshot()
        with patch.object(self.runner, "_v278_audit_locked", side_effect=reject):
            self.assertIs(self.seal(), False)
        self.assertIs(self.custody.audit(self.head), True)
        self.assertEqual(self.custody.snapshot(), before)
        self.assertIs(self.seal(), True)

    def test_authority_policy_is_immutable(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.seal(), True)
        with closing(sqlite3.connect(self.custody.path)) as db:
            for sql in ("UPDATE publication_authority SET policy=zeroblob(32)",
                        "DELETE FROM publication_authority",
                        "INSERT OR REPLACE INTO publication_authority VALUES (1,zeroblob(32))"):
                with self.subTest(sql=sql):
                    with self.assertRaises(sqlite3.IntegrityError):
                        db.execute(sql)
                    db.rollback()
        self.assertIs(self.verify(), True)

    def test_competing_new_writers_commit_only_once(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        self.assertIs(self.seal(), True)
        self.custody.advance()
        barrier = Barrier(2, timeout=10)
        def submit():
            barrier.wait()
            return self.append()
        with ThreadPoolExecutor(max_workers=2) as pool:
            one, two = pool.submit(submit), pool.submit(submit)
            self.assertEqual(sorted((one.result(timeout=30), two.result(timeout=30))), [False, True])
        self.head = self.custody.current()
        self.assertEqual(len(self.custody.snapshot()[2]), 2)
        self.assertIs(self.verify(), True)

    def test_preseal_copy_rejected_by_new_audit(self):
        import sqlite3
        from contextlib import closing
        restored = str(Path(self.custody.path).with_name("v278-preseal.sqlite"))
        with closing(sqlite3.connect(self.custody.path)) as src:
            with closing(sqlite3.connect(restored)) as dst:
                src.backup(dst)
        self.assertIs(self.seal(), True)
        self.assertIs(self.verify(ledger=restored), False)
        self.assertIs(self.verify(), True)



class ExternalAuthoritySealV279Tests(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        self.fixture = MandatoryPublicationAuthorityV278Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.assertIs(self.fixture.seal(), True)
        self.raw = lambda key: key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.keys = tuple(sorted((Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()),
                                 key=lambda k: hashlib.sha256(self.raw(k)).digest()))
        self.previous = hashlib.sha256(b"synthetic external seal predecessor").digest()
        self.seal = self.signed_seal()

    def signed_seal(self, *, keys=None, sequence=1, previous=None):
        keys = self.keys if keys is None else keys
        keys = tuple(sorted(keys, key=lambda k: hashlib.sha256(self.raw(k)).digest()))
        public = tuple(self.raw(k) for k in keys)
        pins = tuple(hashlib.sha256(k).digest() for k in public)
        a = self.fixture.audit_args()
        policy = self.runner._v278_policy_digest(
            a["registry"], a["trusted_root"], a["root_activation_digest"],
            a["roster_initial_digest"], a["governance_pins"])
        previous = self.previous if previous is None else previous
        message = self.runner.v279_authority_seal_message(
            registry=a["registry"], trusted_root=a["trusted_root"],
            expected_head=a["expected_head"], policy_digest=policy,
            activation_digest=a["expected_activation_digest"], protocol_version=279,
            sequence=sequence, previous_seal_digest=previous, signer_pins=pins)
        signatures = tuple(k.sign(message) for k in keys)
        return dict(protocol_version=279, minimum_protocol_version=279,
                    seal_sequence=sequence, minimum_seal_sequence=sequence,
                    previous_seal_digest=previous, external_signer_pins=pins,
                    seal_keys=public, seal_signatures=signatures,
                    expected_seal_digest=self.runner.v279_authority_seal_digest(
                        message, public, signatures))

    def verify(self, **changes):
        args = self.fixture.audit_args()
        args.update(self.seal)
        args.update(changes)
        return self.runner.verify_v279_external_authority_seal(**args)

    def test_exact_external_seal_and_read_only_snapshot(self):
        before = self.fixture.custody.snapshot()
        self.assertIs(self.verify(), True)
        self.assertEqual(self.fixture.custody.snapshot(), before)

    def test_protocol_and_sequence_downgrade_denied(self):
        self.assertIs(self.verify(), True)
        for field, value in (("protocol_version", 278), ("minimum_protocol_version", 278),
                             ("minimum_protocol_version", 280), ("minimum_seal_sequence", 2),
                             ("seal_sequence", True), ("minimum_seal_sequence", True)):
            with self.subTest(field=field, value=value):
                self.assertIs(self.verify(**{field: value}), False)

    def test_both_signatures_pins_and_exact_digest_required(self):
        self.assertIs(self.verify(), True)
        for field in ("seal_keys", "seal_signatures", "external_signer_pins"):
            for index in range(2):
                bad = list(self.seal[field])
                bad[index] = bytes(len(bad[index]))
                with self.subTest(field=field, index=index):
                    self.assertIs(self.verify(**{field: tuple(bad)}), False)
        for field in ("expected_seal_digest", "previous_seal_digest",
                      "expected_activation_digest", "root_activation_digest"):
            with self.subTest(field=field):
                self.assertIs(self.verify(**{field: bytes(32)}), False)

    def test_internal_historical_witnesses_cannot_be_external_witnesses(self):
        for keys in (self.fixture.custody.fixture.ledger.old,
                     self.fixture.custody.fixture.ledger.new):
            with self.subTest(keys=keys):
                self.assertIs(self.verify(**self.signed_seal(keys=keys)), False)

    def test_conflicting_signed_seal_not_equal_to_external_anchor(self):
        conflicting = self.signed_seal(previous=hashlib.sha256(b"fork").digest())
        self.assertIs(self.verify(**conflicting), True)
        conflicting["expected_seal_digest"] = self.seal["expected_seal_digest"]
        self.assertIs(self.verify(**conflicting), False)
        self.assertIs(self.verify(), True)

    def test_old_ledger_and_receipt_rejected_against_new_external_anchor(self):
        import sqlite3
        from contextlib import closing
        old = dict(self.seal)
        old_head = self.fixture.head
        restored = str(Path(self.fixture.custody.path).with_name("v279-old.sqlite"))
        with closing(sqlite3.connect(self.fixture.custody.path)) as src:
            with closing(sqlite3.connect(restored)) as dst:
                src.backup(dst)
        self.fixture.custody.advance()
        self.assertIs(self.fixture.append(), True)
        self.fixture.head = self.fixture.custody.current()
        self.seal = self.signed_seal(sequence=2, previous=old["expected_seal_digest"])
        self.assertIs(self.verify(), True)
        self.assertIs(self.verify(ledger=restored), False)
        old["minimum_seal_sequence"] = 2
        old["expected_seal_digest"] = self.seal["expected_seal_digest"]
        self.assertIs(self.verify(ledger=restored, expected_head=old_head, **old), False)



class DurableExternalSealJournalV280Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = ExternalAuthoritySealV279Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.authority = self.fixture.fixture
        self.ledger = self.authority.custody.path
        self.journal = str(Path(self.ledger).with_name("v280-seals.sqlite"))
        self.root = (0, *self.authority.custody.root, self.fixture.previous)
        self.previous = self.root
        a = self.authority.audit_args()
        self.policy = self.runner._v278_policy_digest(
            a["registry"], a["trusted_root"], a["root_activation_digest"],
            a["roster_initial_digest"], a["governance_pins"])
        self.assertIs(self.runner.initialize_v280_seal_journal(
            self.journal, registry=a["registry"], trusted_root=a["trusted_root"],
            policy_digest=self.policy, external_signer_pins=self.fixture.seal["external_signer_pins"],
            seal_root=self.root), True)

    def head(self):
        seal = self.fixture.seal
        return (seal["seal_sequence"], *self.authority.head, seal["expected_seal_digest"])

    def common(self):
        a = self.authority.audit_args()
        a.pop("ledger")
        a.pop("expected_head")
        a.pop("expected_activation_digest")
        a.update(journal=self.journal, ledger=self.ledger, seal_root=self.root,
                 expected_seal_head=self.head(), minimum_protocol_version=279,
                 minimum_seal_sequence=self.head()[0],
                 external_signer_pins=self.fixture.seal["external_signer_pins"])
        return a

    def append(self, **changes):
        a = self.common()
        a.update(previous_seal_head=self.previous,
                 seal_keys=self.fixture.seal["seal_keys"],
                 seal_signatures=self.fixture.seal["seal_signatures"])
        a.update(changes)
        return self.runner.append_v280_seal(**a)

    def verify(self, **changes):
        a = self.common()
        a.update(changes)
        return self.runner.verify_v280_seal_journal(**a)

    def advance(self):
        self.previous = self.head()
        self.authority.custody.advance()
        self.assertIs(self.authority.append(), True)
        self.authority.head = self.authority.custody.current()
        self.fixture.seal = self.fixture.signed_seal(
            sequence=self.previous[0]+1, previous=self.previous[4])

    def snapshot(self):
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.journal)) as db:
            return tuple(tuple(db.execute("SELECT * FROM " + table + " ORDER BY 1"))
                         for table in ("seal_root", "seal_head", "seal_history"))

    def test_three_seals_and_independent_reopen(self):
        for i in range(3):
            before = self.snapshot()
            self.assertIs(self.append(), True)
            self.assertIs(self.verify(), True)
            after = self.snapshot()
            self.assertEqual(after[0], before[0])
            self.assertEqual(after[2][:-1], before[2])
            self.assertEqual(len(after[2]), i+1)
            if i < 2:
                self.advance()

    def test_replay_and_wrong_predecessor_fail_closed(self):
        self.assertIs(self.append(), True)
        state = self.snapshot()
        self.assertIs(self.append(), False)
        self.assertEqual(self.snapshot(), state)
        self.advance()
        valid = self.fixture.seal
        self.fixture.seal = self.fixture.signed_seal(
            sequence=2, previous=hashlib.sha256(b"conflicting predecessor").digest())
        self.assertIs(self.append(), False)
        self.assertEqual(self.snapshot(), state)
        self.fixture.seal = valid
        self.assertIs(self.append(), True)
        self.assertIs(self.verify(), True)

    def test_invalid_signature_and_cross_audit_failure_roll_back(self):
        before = self.snapshot()
        signatures = self.fixture.seal["seal_signatures"]
        self.assertIs(self.append(seal_signatures=(bytes(64), signatures[1])), False)
        self.assertEqual(self.snapshot(), before)
        original = self.runner._v280_publications_locked
        def reject(source, db, **kwargs):
            self.assertTrue(source.in_transaction)
            self.assertTrue(db.in_transaction)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM seal_history").fetchone(), (1,))
            self.assertIs(original(source, db, **kwargs), True)
            return False
        with patch.object(self.runner, "_v280_publications_locked", side_effect=reject):
            self.assertIs(self.append(), False)
        self.assertEqual(self.snapshot(), before)
        self.assertIs(self.append(), True)

    def test_concurrent_append_only_one_commits(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        barrier = Barrier(2, timeout=10)
        def submit():
            barrier.wait()
            return self.append()
        with ThreadPoolExecutor(max_workers=2) as pool:
            a, b = pool.submit(submit), pool.submit(submit)
            self.assertEqual(sorted((a.result(timeout=30), b.result(timeout=30))), [False, True])
        self.assertIs(self.verify(), True)
        self.assertEqual(len(self.snapshot()[2]), 1)

    def test_old_journal_and_version_floors_rejected(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.append(), True)
        restored = str(Path(self.journal).with_name("v280-restored.sqlite"))
        with closing(sqlite3.connect(self.journal)) as src:
            with closing(sqlite3.connect(restored)) as dst:
                src.backup(dst)
        self.advance()
        self.assertIs(self.append(), True)
        self.assertIs(self.verify(), True)
        self.assertIs(self.verify(journal=restored), False)
        self.assertIs(self.verify(minimum_protocol_version=278), False)
        self.assertIs(self.verify(minimum_seal_sequence=3), False)
        self.assertIs(self.verify(journal=self.ledger), False)

    def test_immutable_root_and_history(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.append(), True)
        before = self.snapshot()
        with closing(sqlite3.connect(self.journal)) as db:
            for table in ("seal_root", "seal_history"):
                for sql in ("UPDATE " + table + " SET seal=seal",
                            "DELETE FROM " + table,
                            "INSERT OR REPLACE INTO " + table + " SELECT * FROM " + table):
                    with self.subTest(sql=sql):
                        with self.assertRaises(sqlite3.IntegrityError):
                            db.execute(sql)
                        db.rollback()
        self.assertEqual(self.snapshot(), before)
        self.assertIs(self.verify(), True)



class ExternalWitnessSuccessionV281Tests(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.custody = DurableExternalSealJournalV280Tests()
        self.custody.setUp()
        self.addCleanup(self.custody.doCleanups)
        self.runner = self.custody.runner
        self.fixture = self.custody.fixture
        self.old = self.fixture.keys
        self.new = tuple(sorted((Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()),
                                key=lambda k: hashlib.sha256(self.fixture.raw(k)).digest()))
        self.initial_pins = self.pins(self.old)
        a = self.custody.common()
        self.context = self.runner._v280_context(
            a["registry"], a["trusted_root"], self.custody.policy, self.initial_pins)
        self.initial_digest = self.runner.v281_external_roster_digest(
            self.context, 1, self.initial_pins, bytes(32),
            self.custody.root[0]+1, self.custody.root[4])
        self.assertIs(self.custody.append(), True)
        self.first = self.custody.head()
        self.transitions = ()
        self.final_digest = self.initial_digest

    def pins(self, keys):
        return tuple(hashlib.sha256(self.fixture.raw(k)).digest() for k in keys)

    def transition(self, old, new, epoch, previous_digest, sequence, predecessor):
        digest = self.runner.v281_external_roster_digest(
            self.context, epoch, self.pins(new), previous_digest, sequence, predecessor)
        message = self.runner.v281_external_succession_message(
            self.context, epoch-1, previous_digest, digest)
        return (self.pins(new), sequence, predecessor,
                tuple(self.fixture.raw(k) for k in old), tuple(k.sign(message) for k in old),
                tuple(self.fixture.raw(k) for k in new), tuple(k.sign(message) for k in new)), digest

    def roster(self, **changes):
        a = dict(context=self.context, seal_root=self.custody.root,
                 initial_pins=self.initial_pins, initial_roster_digest=self.initial_digest,
                 transitions=self.transitions, forbidden_pins=(),
                 minimum_epoch=1, minimum_roster_digest=self.initial_digest,
                 final_epoch=len(self.transitions)+1, final_roster_digest=self.final_digest)
        a.update(changes)
        return self.runner.verify_v281_external_witness_succession(**a)

    def verify(self, **changes):
        a = self.custody.common()
        a.pop("external_signer_pins")
        a.update(external_initial_pins=self.initial_pins,
                 external_initial_roster_digest=self.initial_digest,
                 external_transitions=self.transitions,
                 external_minimum_epoch=len(self.transitions)+1,
                 external_minimum_roster_digest=self.final_digest,
                 external_final_epoch=len(self.transitions)+1,
                 external_final_roster_digest=self.final_digest)
        a.update(changes)
        return self.runner.verify_v281_external_seal_history(**a)

    def rotate(self, *, signer=None, predecessor=None, effective_sequence=2):
        import sqlite3
        from contextlib import closing
        predecessor = self.first[4] if predecessor is None else predecessor
        transition, self.final_digest = self.transition(
            self.old, self.new, 2, self.initial_digest, effective_sequence, predecessor)
        self.transitions = (transition,)
        self.custody.advance()
        self.fixture.seal = self.fixture.signed_seal(
            keys=self.new if signer is None else signer, sequence=2, previous=self.first[4])
        head = self.custody.head()
        # Synthetic evidence import only: no rotation-aware production writer exists.
        with closing(sqlite3.connect(self.custody.journal)) as db:
            with db:
                db.execute("INSERT INTO seal_history VALUES (?,?,?,?,?,?,?,?,?,?)",
                           (*head, self.fixture.fixture.authority.final_activation,
                            *self.fixture.seal["seal_keys"], *self.fixture.seal["seal_signatures"]))
                db.execute("UPDATE seal_head SET sequence=?,generation=?,checkpoint=?,publication=?,seal=?", head)

    def test_initial_pair_and_independent_anchor(self):
        self.assertIs(self.verify(), True)
        self.assertIs(self.verify(external_initial_roster_digest=bytes(32)), False)
        self.assertIs(self.verify(external_final_roster_digest=bytes(32)), False)

    def test_valid_rotation_preserves_historical_seals(self):
        before = self.custody.snapshot()
        self.rotate()
        self.assertIs(self.verify(), True)
        self.assertEqual(self.custody.snapshot()[2][0], before[2][0])
        self.assertIs(self.custody.verify(), False)

    def test_retired_signers_cannot_sign_after_rotation(self):
        self.rotate(signer=self.old)
        self.assertIs(self.verify(), False)

    def test_signed_wrong_predecessor_and_future_activation_rejected(self):
        self.rotate(predecessor=bytes(32))
        self.assertIsNotNone(self.roster())
        self.assertIs(self.verify(), False)
        transition, digest = self.transition(self.old, self.new, 2,
                                            self.initial_digest, 3, self.first[4])
        self.assertIs(self.verify(external_transitions=(transition,),
                                  external_minimum_roster_digest=digest,
                                  external_final_roster_digest=digest), False)

    def test_four_signatures_and_minimum_epoch_required(self):
        transition, digest = self.transition(self.old, self.new, 2,
                                            self.initial_digest, 2, self.first[4])
        self.transitions, self.final_digest = (transition,), digest
        self.assertIsNotNone(self.roster())
        for field in (4, 6):
            for index in range(2):
                bad = list(transition)
                signatures = list(bad[field])
                signatures[index] = bytes(64)
                bad[field] = tuple(signatures)
                with self.subTest(field=field, index=index):
                    self.assertIsNone(self.roster(transitions=(tuple(bad),)))
        self.assertIsNone(self.roster(minimum_epoch=2))
        self.assertIsNone(self.roster(minimum_epoch=3))
        self.assertIsNone(self.roster(forbidden_pins=(self.pins(self.new)[0],)))

    def test_permanent_revocation_prevents_return(self):
        transition, digest = self.transition(self.old, self.new, 2,
                                            self.initial_digest, 2, self.first[4])
        reverse, final = self.transition(self.new, self.old, 3,
                                         digest, 3, hashlib.sha256(b"next").digest())
        self.transitions, self.final_digest = (transition, reverse), final
        self.assertIsNone(self.roster())



class AtomicExternalWitnessRotationV282Tests(unittest.TestCase):
    def setUp(self):
        self.rotation = ExternalWitnessSuccessionV281Tests()
        self.rotation.setUp()
        self.addCleanup(self.rotation.doCleanups)
        self.runner = self.rotation.runner
        self.custody = self.rotation.custody
        self.fixture = self.rotation.fixture

    def common(self):
        r = self.rotation
        args = self.custody.common()
        args.pop("external_signer_pins")
        args.update(external_initial_pins=r.initial_pins,
                    external_initial_roster_digest=r.initial_digest,
                    external_transitions=r.transitions,
                    external_minimum_epoch=len(r.transitions)+1,
                    external_minimum_roster_digest=r.final_digest,
                    external_final_epoch=len(r.transitions)+1,
                    external_final_roster_digest=r.final_digest)
        return args

    def seal(self, **changes):
        args = self.common()
        args.update(changes)
        return self.runner.seal_v282_succession_journal(**args)

    def verify(self, **changes):
        args = self.common()
        args.update(changes)
        return self.runner.verify_v282_succession_journal(**args)

    def append(self, **changes):
        args = self.common()
        args.update(previous_seal_head=self.custody.previous,
                    previous_roster_digest=self.prior_roster,
                    seal_keys=self.fixture.seal["seal_keys"],
                    seal_signatures=self.fixture.seal["seal_signatures"])
        args.update(changes)
        return self.runner.append_v282_external_seal(**args)

    def prepare_rotation(self, *, retired=False):
        r = self.rotation
        self.prior_roster = r.final_digest
        transition, digest = r.transition(r.old, r.new, 2, r.initial_digest,
                                          2, r.first[4])
        r.transitions, r.final_digest = (transition,), digest
        self.custody.advance()
        self.fixture.seal = self.fixture.signed_seal(
            keys=r.old if retired else r.new, sequence=2, previous=r.first[4])

    def snapshot(self):
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.custody.journal)) as db:
            return tuple(tuple(db.execute("SELECT * FROM " + table + " ORDER BY 1"))
                         for table in ("seal_root", "seal_head", "seal_history",
                                       "seal_succession_root", "seal_succession"))

    def test_migration_and_atomic_rotation_then_successor_append(self):
        before = self.custody.snapshot()
        self.assertIs(self.verify(), False)
        self.assertIs(self.seal(), True)
        self.assertEqual(self.custody.snapshot(), before)
        self.assertIs(self.verify(), True)
        self.assertIs(self.seal(), False)
        self.prepare_rotation()
        self.assertIs(self.custody.append(), False)
        self.assertIs(self.append(), True)
        self.assertIs(self.verify(), True)
        rotated = self.snapshot()
        self.assertEqual(rotated[2][0], before[2][0])
        self.assertEqual(len(rotated[4]), 1)
        self.prior_roster = self.rotation.final_digest
        self.custody.advance()
        self.fixture.seal = self.fixture.signed_seal(
            keys=self.rotation.new, sequence=3, previous=self.custody.previous[4])
        self.assertIs(self.append(), True)
        self.assertIs(self.verify(), True)
        self.assertEqual(self.snapshot()[4], rotated[4])

    def test_invalid_prior_anchor_and_retired_signers_roll_back(self):
        self.assertIs(self.seal(), True)
        before = self.snapshot()
        self.prepare_rotation(retired=True)
        self.assertIs(self.append(), False)
        self.assertEqual(self.snapshot(), before)
        self.fixture.seal = self.fixture.signed_seal(
            keys=self.rotation.new, sequence=2, previous=self.rotation.first[4])
        self.assertIs(self.append(previous_roster_digest=bytes(32)), False)
        self.assertEqual(self.snapshot(), before)
        self.assertIs(self.append(), True)

    def test_cross_ledger_failure_rolls_back_rotation_and_seal(self):
        self.assertIs(self.seal(), True)
        before = self.snapshot()
        self.prepare_rotation()
        original = self.runner._v280_publications_locked
        def reject(source, db, **kwargs):
            self.assertTrue(db.in_transaction)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM seal_succession").fetchone(), (1,))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM seal_history").fetchone(), (2,))
            self.assertIs(original(source, db, **kwargs), True)
            return False
        with patch.object(self.runner, "_v280_publications_locked", side_effect=reject):
            self.assertIs(self.append(), False)
        self.assertEqual(self.snapshot(), before)
        self.assertIs(self.append(), True)
        self.assertIs(self.verify(), True)

    def test_competing_rotations_commit_only_once(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        self.assertIs(self.seal(), True)
        self.prepare_rotation()
        barrier = Barrier(2, timeout=10)
        def submit():
            barrier.wait()
            return self.append()
        with ThreadPoolExecutor(max_workers=2) as pool:
            a, b = pool.submit(submit), pool.submit(submit)
            self.assertEqual(sorted((a.result(timeout=30), b.result(timeout=30))), [False, True])
        self.assertEqual(len(self.snapshot()[4]), 1)
        self.assertIs(self.verify(), True)

    def test_succession_evidence_immutable_and_old_copy_rejected(self):
        import sqlite3
        from contextlib import closing
        restored = str(Path(self.custody.journal).with_name("v282-preseal.sqlite"))
        with closing(sqlite3.connect(self.custody.journal)) as src:
            with closing(sqlite3.connect(restored)) as dst:
                src.backup(dst)
        self.assertIs(self.seal(), True)
        self.assertIs(self.verify(journal=restored), False)
        self.prepare_rotation()
        self.assertIs(self.append(), True)
        before = self.snapshot()
        with closing(sqlite3.connect(self.custody.journal)) as db:
            for table, field in (("seal_succession_root", "digest"),
                                 ("seal_succession", "evidence")):
                for sql in ("UPDATE " + table + " SET " + field + "=" + field,
                            "DELETE FROM " + table,
                            "INSERT OR REPLACE INTO " + table + " SELECT * FROM " + table):
                    with self.subTest(sql=sql):
                        with self.assertRaises(sqlite3.IntegrityError):
                            db.execute(sql)
                        db.rollback()
        self.assertEqual(self.snapshot(), before)
        self.assertIs(self.verify(), True)

    def test_migration_postcheck_failure_rolls_back_catalog(self):
        before = self.custody.snapshot()
        with patch.object(self.runner, "_v280_publications_locked", return_value=False):
            self.assertIs(self.seal(), False)
        self.assertEqual(self.custody.snapshot(), before)
        self.assertIs(self.custody.verify(), True)
        self.assertIs(self.seal(), True)



class IndependentSuccessionCheckpointV283Tests(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.atomic = AtomicExternalWitnessRotationV282Tests()
        self.atomic.setUp()
        self.addCleanup(self.atomic.doCleanups)
        self.runner = self.atomic.runner
        self.rotation = self.atomic.rotation
        self.raw = self.atomic.fixture.raw
        self.keys = tuple(sorted((Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()),
                                 key=lambda k: hashlib.sha256(self.raw(k)).digest()))
        self.pins = self.rotation.pins(self.keys)
        self.origin = hashlib.sha256(b"synthetic independent checkpoint origin").digest()
        self.context = self.runner.v283_attestation_context(
            self.rotation.context, self.atomic.custody.root,
            self.rotation.initial_digest, self.pins)
        self.assertIs(self.atomic.seal(), True)
        self.first = self.record(self.atomic.custody.head(), 1,
                                 self.rotation.initial_digest, (), self.origin)
        self.primary = (self.first,)
        self.tip = self.digest(self.first)

    def record(self, head, epoch, roster, transitions, predecessor, evidence=None):
        if evidence is None:
            evidence = self.runner.v283_evidence_digest(self.rotation.initial_digest, transitions)
        message = self.runner.v283_checkpoint_message(
            self.context, head, epoch, roster, evidence, predecessor)
        return (head, epoch, roster, evidence, predecessor,
                tuple(self.raw(k) for k in self.keys), tuple(k.sign(message) for k in self.keys))

    def digest(self, record):
        return self.runner.v283_checkpoint_digest(
            self.runner.v283_checkpoint_message(self.context, *record[:5]),
            record[5], record[6])

    def audit(self, **changes):
        args = self.atomic.common()
        args.update(attestation_pins=self.pins, attestation_origin=self.origin,
                    expected_attestation_digest=self.tip, primary_view=self.primary,
                    observed_view=self.primary)
        args.update(changes)
        return self.runner.audit_v283_succession_checkpoints(**args)

    def rotate(self):
        self.atomic.prepare_rotation()
        self.assertIs(self.atomic.append(), True)
        second = self.record(self.atomic.custody.head(), 2, self.rotation.final_digest,
                             self.rotation.transitions, self.tip)
        self.primary += (second,)
        self.tip = self.digest(second)

    def test_exact_checkpoint_history_before_and_after_rotation(self):
        before = self.atomic.snapshot()
        self.assertEqual(self.audit(), "VERIFIED")
        self.assertEqual(self.atomic.snapshot(), before)
        self.rotate()
        before = self.atomic.snapshot()
        self.assertEqual(self.audit(), "VERIFIED")
        self.assertEqual(self.atomic.snapshot(), before)

    def test_authentic_historical_split_view_is_quarantined(self):
        self.rotate()
        first = self.primary[0]
        head = first[0][:4] + (hashlib.sha256(b"conflicting seal").digest(),)
        alternate = self.record(head, 1, self.rotation.initial_digest, (), self.origin)
        second = self.record(self.primary[1][0], 2, self.rotation.final_digest,
                             self.rotation.transitions, self.digest(alternate))
        self.assertEqual(self.audit(observed_view=(alternate, second)), "QUARANTINE")
        self.assertEqual(self.audit(), "VERIFIED")

    def test_bad_signature_or_missing_view_is_denied_not_quarantined(self):
        bad = self.first[:6] + ((bytes(64), self.first[6][1]),)
        self.assertEqual(self.audit(observed_view=(bad,)), "DENY")
        self.assertEqual(self.audit(observed_view=()), "DENY")
        self.assertEqual(self.audit(expected_attestation_digest=bytes(32)), "DENY")
        self.assertEqual(self.audit(attestation_origin=bytes(32)), "DENY")

    def test_signed_false_succession_evidence_is_denied_against_storage(self):
        self.rotate()
        second = self.record(self.primary[1][0], 2, self.rotation.final_digest,
                             self.rotation.transitions, self.digest(self.first),
                             evidence=bytes(32))
        false_view = (self.first, second)
        self.assertEqual(self.audit(primary_view=false_view, observed_view=false_view,
                                    expected_attestation_digest=self.digest(second)), "DENY")

    def test_stale_prefix_and_downgrade_denied(self):
        self.rotate()
        self.assertEqual(self.audit(observed_view=(self.first,)), "DENY")
        self.assertEqual(self.audit(minimum_protocol_version=278), "DENY")
        self.assertEqual(self.audit(minimum_seal_sequence=3), "DENY")
        self.assertEqual(self.audit(), "VERIFIED")

    def test_external_checkpoint_keys_must_be_separate(self):
        self.keys = self.rotation.old
        self.pins = self.rotation.pins(self.keys)
        self.context = self.runner.v283_attestation_context(
            self.rotation.context, self.atomic.custody.root,
            self.rotation.initial_digest, self.pins)
        first = self.record(self.atomic.custody.head(), 1, self.rotation.initial_digest,
                            (), self.origin)
        self.assertEqual(self.audit(attestation_pins=self.pins, primary_view=(first,),
                                    observed_view=(first,),
                                    expected_attestation_digest=self.digest(first)), "DENY")



class DurableConstitutionalQuarantineV284Tests(unittest.TestCase):
    def setUp(self):
        self.attest = IndependentSuccessionCheckpointV283Tests()
        self.attest.setUp()
        self.addCleanup(self.attest.doCleanups)
        self.atomic = self.attest.atomic
        self.runner = self.attest.runner
        self.journal = self.atomic.custody.journal

    def common(self, **changes):
        args = self.atomic.common()
        args.update(quarantine_pins=self.attest.pins,
                    quarantine_origin=self.attest.origin)
        args.update(changes)
        return args

    def seal(self, **changes):
        return self.runner.seal_v284_quarantine_journal(**self.common(**changes))

    def verify(self, **changes):
        return self.runner.verify_v284_clear_journal(**self.common(**changes))

    def append(self, **changes):
        args = self.common(previous_seal_head=self.atomic.custody.previous,
                    previous_roster_digest=self.atomic.prior_roster,
                    seal_keys=self.atomic.fixture.seal["seal_keys"],
                    seal_signatures=self.atomic.fixture.seal["seal_signatures"])
        args.update(changes)
        return self.runner.append_v284_external_seal(**args)

    def evidence_args(self, **changes):
        args = dict(journal=self.journal, context=self.attest.context,
                    seal_root=self.atomic.custody.root,
                    attestation_origin=self.attest.origin, attestation_pins=self.attest.pins)
        args.update(changes)
        return args

    def alternate(self):
        first = self.attest.first
        head = first[0][:4] + (hashlib.sha256(b"v284 conflicting seal").digest(),)
        return self.attest.record(head, 1, self.attest.rotation.initial_digest,
                                  (), self.attest.origin)

    def record(self, **changes):
        args = self.evidence_args(primary_view=(self.attest.first,),
                                  observed_view=(self.alternate(),))
        args.update(changes)
        return self.runner.record_v284_signed_conflict(**args)

    def audit(self, **changes):
        return self.runner.audit_v284_conflict_register(**self.evidence_args(**changes))

    def test_migration_clear_and_legacy_writer_denied(self):
        before = self.atomic.snapshot()
        self.assertIs(self.verify(), False)
        self.assertIs(self.seal(), True)
        self.assertEqual(self.atomic.snapshot(), before)
        self.assertIs(self.verify(), True)
        self.assertEqual(self.audit(), ())
        self.assertIs(self.seal(), False)
        self.atomic.prepare_rotation()
        self.assertIs(self.atomic.append(), False)
        self.assertIs(self.append(), True)
        self.assertIs(self.verify(), True)
        self.assertEqual(self.audit(), ())

    def test_signed_conflict_is_durable_and_blocks_rotation(self):
        self.assertIs(self.seal(), True)
        before = self.atomic.snapshot()
        digests = self.record()
        self.assertIsInstance(digests, tuple)
        self.assertEqual(len(digests), 1)
        self.assertEqual(self.audit(), digests)
        self.assertIs(self.verify(), False)
        self.atomic.prepare_rotation()
        self.assertIs(self.append(), False)
        self.assertEqual(self.atomic.snapshot(), before)
        self.assertEqual(self.audit(), digests)

    def test_reversed_observation_is_idempotent(self):
        self.assertIs(self.seal(), True)
        first = self.record()
        self.assertEqual(len(first), 1)
        self.assertEqual(self.record(primary_view=(self.alternate(),),
                                     observed_view=(self.attest.first,)), first)
        self.assertEqual(self.audit(), first)

    def test_invalid_or_nonconflicting_evidence_does_not_latch(self):
        self.assertIs(self.seal(), True)
        bad = self.alternate()
        bad = bad[:6] + ((bytes(64), bad[6][1]),)
        self.assertIsNone(self.record(observed_view=(bad,)))
        self.assertIsNone(self.record(observed_view=(self.attest.first,)))
        self.assertIsNone(self.record(context=bytes(32)))
        self.assertEqual(self.audit(), ())
        self.assertIs(self.verify(), True)

    def test_conflict_and_policy_cannot_be_updated_or_deleted(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.seal(), True)
        digests = self.record()
        with closing(sqlite3.connect(self.journal)) as db:
            for table, field in (("seal_conflict", "evidence"),
                                 ("seal_quarantine_root", "origin")):
                for sql in ("UPDATE " + table + " SET " + field + "=" + field,
                            "DELETE FROM " + table,
                            "INSERT OR REPLACE INTO " + table + " SELECT * FROM " + table):
                    with self.subTest(sql=sql):
                        with self.assertRaises(sqlite3.IntegrityError):
                            db.execute(sql)
                        db.rollback()
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("UPDATE seal_head SET sequence=sequence")
            db.rollback()
        self.assertEqual(self.audit(), digests)

    def test_migration_failure_leaves_original_catalog(self):
        before = self.atomic.snapshot()
        with patch.object(self.runner, "_v280_publications_locked", return_value=False):
            self.assertIs(self.seal(), False)
        self.assertEqual(self.atomic.snapshot(), before)
        self.assertIs(self.atomic.verify(), True)
        self.assertIsNone(self.audit())
        self.assertIs(self.seal(), True)

    def test_quarantine_policy_requires_independent_pins_and_exact_origin(self):
        self.assertIs(self.seal(quarantine_pins=self.attest.rotation.initial_pins), False)
        self.assertIs(self.seal(), True)
        self.assertIs(self.verify(quarantine_origin=bytes(32)), False)
        self.assertIsNone(self.audit(attestation_origin=bytes(32)))
        self.assertIs(self.verify(), True)



class ConstitutionalRecoveryTribunalV285Tests(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.quarantine = DurableConstitutionalQuarantineV284Tests()
        self.quarantine.setUp()
        self.addCleanup(self.quarantine.doCleanups)
        self.runner = self.quarantine.runner
        self.raw = self.quarantine.attest.raw
        self.keys = tuple(sorted((Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()),
                                 key=lambda k: hashlib.sha256(self.raw(k)).digest()))
        self.context = hashlib.sha256(b"PALACO-PP:RECOVERY-CONTEXT:v285\x00" +
            self.quarantine.attest.context + self.quarantine.attest.origin).digest()
        self.predecessor = hashlib.sha256(b"synthetic recovery origin").digest()
        self.plan = hashlib.sha256(b"synthetic recovery plan").digest()
        self.assertIs(self.quarantine.seal(), True)
        self.conflicts = self.quarantine.record()
        self.assertEqual(len(self.conflicts), 1)
        self.receipt = self.signed_decision()

    def signed_decision(self, *, keys=None, conflicts=None, decision="RECOMMEND_RECOVERY",
                        plan=None, sequence=1, predecessor=None, head=None, roster=None):
        keys = self.keys if keys is None else keys
        keys = tuple(sorted(keys, key=lambda k: hashlib.sha256(self.raw(k)).digest()))
        public = tuple(self.raw(k) for k in keys)
        pins = tuple(hashlib.sha256(k).digest() for k in public)
        conflicts = self.conflicts if conflicts is None else conflicts
        plan = self.plan if plan is None else plan
        predecessor = self.predecessor if predecessor is None else predecessor
        a = self.quarantine.common()
        head = a["expected_seal_head"] if head is None else head
        roster = a["external_final_roster_digest"] if roster is None else roster
        message = self.runner.v285_recovery_message(
            self.context, head, roster, conflicts, decision, plan, sequence, predecessor, pins)
        signatures = tuple(k.sign(message) for k in keys)
        return dict(tribunal_pins=pins, tribunal_keys=public, tribunal_signatures=signatures,
                    conflict_digests=conflicts, decision=decision, plan_digest=plan,
                    decision_sequence=sequence, minimum_decision_sequence=sequence,
                    previous_decision_digest=predecessor,
                    expected_decision_digest=self.runner.v285_recovery_digest(
                        message, public, signatures))

    def verify(self, **changes):
        args = self.quarantine.common()
        args.update(self.receipt)
        args.update(changes)
        return self.runner.verify_v285_recovery_decision(**args)

    def test_signed_recommendation_is_read_only_and_never_releases_quarantine(self):
        before = self.quarantine.atomic.snapshot()
        self.assertEqual(self.verify(), "RECOMMEND_RECOVERY")
        self.assertEqual(self.quarantine.audit(), self.conflicts)
        self.assertEqual(self.quarantine.atomic.snapshot(), before)
        self.assertIs(self.quarantine.verify(), False)
        self.quarantine.atomic.prepare_rotation()
        self.assertIs(self.quarantine.append(), False)
        self.assertEqual(self.quarantine.atomic.snapshot(), before)

    def test_signed_keep_quarantine_decision(self):
        self.assertEqual(self.verify(**self.signed_decision(decision="KEEP_QUARANTINE")),
                         "KEEP_QUARANTINE")
        self.assertIs(self.quarantine.verify(), False)

    def test_both_signatures_and_external_digest_required(self):
        for index in range(2):
            bad = list(self.receipt["tribunal_signatures"])
            bad[index] = bytes(64)
            with self.subTest(index=index):
                self.assertEqual(self.verify(tribunal_signatures=tuple(bad)), "DENY")
        for field in ("expected_decision_digest", "previous_decision_digest",
                      "plan_digest", "quarantine_origin"):
            with self.subTest(field=field):
                self.assertEqual(self.verify(**{field: bytes(32)}), "DENY")

    def test_historical_and_attestation_keys_cannot_act_as_tribunal(self):
        for keys in (self.quarantine.attest.rotation.old, self.quarantine.attest.keys):
            with self.subTest(keys=keys):
                self.assertEqual(self.verify(**self.signed_decision(keys=keys)), "DENY")

    def test_incomplete_or_wrong_conflict_set_rejected_even_when_signed(self):
        self.assertEqual(self.verify(**self.signed_decision(conflicts=(bytes(32),))), "DENY")
        first = self.quarantine.attest.first
        head = first[0][:4] + (hashlib.sha256(b"second v285 conflict").digest(),)
        alternate = self.quarantine.attest.record(
            head, 1, self.quarantine.attest.rotation.initial_digest, (),
            self.quarantine.attest.origin)
        current = self.quarantine.record(observed_view=(alternate,))
        self.assertEqual(len(current), 2)
        self.assertEqual(self.verify(), "DENY")
        self.assertEqual(self.verify(**self.signed_decision(conflicts=current)),
                         "RECOMMEND_RECOVERY")

    def test_decision_sequence_and_conflicting_signed_recommendation(self):
        self.assertEqual(self.verify(minimum_decision_sequence=2), "DENY")
        self.assertEqual(self.verify(decision_sequence=True), "DENY")
        alternate = self.signed_decision(plan=hashlib.sha256(b"alternate plan").digest())
        self.assertEqual(self.verify(**alternate), "RECOMMEND_RECOVERY")
        alternate["expected_decision_digest"] = self.receipt["expected_decision_digest"]
        self.assertEqual(self.verify(**alternate), "DENY")

    def test_signed_wrong_head_or_roster_is_denied(self):
        a = self.quarantine.common()
        head = a["expected_seal_head"][:4] + (bytes(32),)
        receipt = self.signed_decision(head=head)
        self.assertEqual(self.verify(expected_seal_head=head, **receipt), "DENY")
        self.assertEqual(self.verify(**self.signed_decision(roster=bytes(32))), "DENY")



class DurableRecoveryDecisionLedgerV286Tests(unittest.TestCase):
    def setUp(self):
        self.tribunal = ConstitutionalRecoveryTribunalV285Tests()
        self.tribunal.setUp()
        self.addCleanup(self.tribunal.doCleanups)
        self.runner = self.tribunal.runner
        # Historical mutation mechanics are exercised only inside synthetic
        # TemporaryDirectory fixtures. No production opt-in is implemented.
        self.historical_gate = self.runner._v293_legacy_recovery_writes_enabled
        legacy = patch.object(self.runner, "_v293_legacy_recovery_writes_enabled",
                              return_value=True)
        legacy.start()
        self.addCleanup(legacy.stop)
        self.path = str(Path(self.tribunal.quarantine.journal).with_name("v286-recovery.sqlite"))
        self.origin = self.tribunal.predecessor
        self.previous = (0, self.origin)
        self.assertIs(self.initialize(), True)

    def initialize(self):
        a = self.tribunal.quarantine.common()
        return self.runner.initialize_v286_recovery_journal(
            self.path, recovery_context=self.tribunal.context,
            seal_head=a["expected_seal_head"], roster_digest=a["external_final_roster_digest"],
            tribunal_pins=self.tribunal.receipt["tribunal_pins"], decision_origin=self.origin)

    def head(self):
        r = self.tribunal.receipt
        return (r["decision_sequence"], r["expected_decision_digest"])

    def common(self, **changes):
        a = self.tribunal.quarantine.common()
        a.update(self.tribunal.receipt)
        a.update(recovery=self.path, decision_origin=self.origin)
        a.update(changes)
        return a

    def append(self, **changes):
        a = self.common(previous_recovery_head=self.previous)
        a.update(changes)
        return self.runner.append_v286_recovery_decision(**a)

    def verify(self, **changes):
        return self.runner.verify_v286_recovery_journal(**self.common(**changes))

    def advance(self, **changes):
        self.previous = self.head()
        self.tribunal.receipt = self.tribunal.signed_decision(
            sequence=self.previous[0]+1, predecessor=self.previous[1], **changes)

    def snapshot(self):
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.path)) as db:
            return tuple(tuple(db.execute("SELECT * FROM " + table + " ORDER BY 1"))
                         for table in ("recovery_root", "recovery_head", "recovery_history"))

    def test_three_decisions_preserve_history_and_quarantine(self):
        self.assertIs(self.verify(), False)
        for i in range(3):
            before = self.snapshot()
            self.assertIs(self.append(), True)
            self.assertIs(self.verify(), True)
            after = self.snapshot()
            self.assertEqual(after[0], before[0])
            self.assertEqual(after[2][:-1], before[2])
            self.assertEqual(len(after[2]), i+1)
            self.assertIs(self.tribunal.quarantine.verify(), False)
            if i < 2:
                self.advance(decision="KEEP_QUARANTINE")
        self.assertIs(self.initialize(), False)

    def test_replay_conflicting_predecessor_and_signature_denied(self):
        self.assertIs(self.append(), True)
        before = self.snapshot()
        self.assertIs(self.append(), False)
        self.advance()
        valid = self.tribunal.receipt
        self.tribunal.receipt = self.tribunal.signed_decision(sequence=2, predecessor=bytes(32))
        self.assertIs(self.append(), False)
        self.tribunal.receipt = valid
        signatures = valid["tribunal_signatures"]
        self.assertIs(self.append(tribunal_signatures=(bytes(64), signatures[1])), False)
        self.assertEqual(self.snapshot(), before)
        self.assertIs(self.append(), True)

    def test_new_conflict_invalidates_old_advice_until_new_decision(self):
        self.assertIs(self.append(), True)
        q = self.tribunal.quarantine
        first = q.attest.first
        head = first[0][:4] + (hashlib.sha256(b"v286 second conflict").digest(),)
        alternate = q.attest.record(head, 1, q.attest.rotation.initial_digest, (), q.attest.origin)
        current = q.record(observed_view=(alternate,))
        self.assertEqual(len(current), 2)
        self.assertIs(self.verify(), False)
        self.advance(conflicts=current)
        self.assertIs(self.append(), True)
        self.assertIs(self.verify(), True)
        self.assertEqual(q.audit(), current)

    def test_failed_post_audit_rolls_back_history_and_head(self):
        original = self.runner._v286_audit_locked
        before = self.snapshot()
        def reject(db, **kwargs):
            if kwargs["exact"]:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM recovery_history").fetchone(), (1,))
                self.assertIs(original(db, **kwargs), True)
                return False
            return original(db, **kwargs)
        with patch.object(self.runner, "_v286_audit_locked", side_effect=reject):
            self.assertIs(self.append(), False)
        self.assertEqual(self.snapshot(), before)
        self.assertIs(self.append(), True)

    def test_concurrent_append_only_one_commits(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        barrier = Barrier(2, timeout=10)
        def submit():
            barrier.wait()
            return self.append()
        with ThreadPoolExecutor(max_workers=2) as pool:
            a, b = pool.submit(submit), pool.submit(submit)
            self.assertEqual(sorted((a.result(timeout=30), b.result(timeout=30))), [False, True])
        self.assertIs(self.verify(), True)

    def test_old_copy_and_same_database_denied(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.append(), True)
        restored = str(Path(self.path).with_name("v286-restored.sqlite"))
        with closing(sqlite3.connect(self.path)) as src:
            with closing(sqlite3.connect(restored)) as dst:
                src.backup(dst)
        self.advance()
        self.assertIs(self.append(), True)
        self.assertIs(self.verify(recovery=restored), False)
        self.assertIs(self.verify(recovery=self.tribunal.quarantine.journal), False)
        self.assertIs(self.verify(minimum_decision_sequence=3), False)
        self.assertIs(self.verify(), True)

    def test_immutable_recovery_evidence(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.append(), True)
        before = self.snapshot()
        with closing(sqlite3.connect(self.path)) as db:
            for table, field in (("recovery_root", "origin"), ("recovery_history", "digest")):
                for sql in ("UPDATE " + table + " SET " + field + "=" + field,
                            "DELETE FROM " + table,
                            "INSERT OR REPLACE INTO " + table + " SELECT * FROM " + table):
                    with self.subTest(sql=sql):
                        with self.assertRaises(sqlite3.IntegrityError):
                            db.execute(sql)
                        db.rollback()
        self.assertEqual(self.snapshot(), before)
        self.assertIs(self.verify(), True)



class CrossLedgerRecoveryBarrierV287Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = DurableRecoveryDecisionLedgerV286Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.assertIs(self.fixture.append(), True)

    def seal(self, **changes):
        return self.runner.seal_v287_recovery_barrier(**self.fixture.common(**changes))

    def verify(self, **changes):
        return self.runner.verify_v287_recovery_barrier(**self.fixture.common(**changes))

    def append(self, **changes):
        a = self.fixture.common(previous_recovery_head=self.fixture.previous)
        a.update(changes)
        return self.runner.append_v287_recovery_decision(**a)

    def test_seal_preserves_history_and_rejects_legacy_writer(self):
        before = self.fixture.snapshot()
        self.assertIs(self.verify(), False)
        self.assertIs(self.seal(), True)
        self.assertEqual(self.fixture.snapshot(), before)
        self.assertIs(self.verify(), True)
        self.assertIs(self.seal(), False)
        self.fixture.advance()
        self.assertIs(self.fixture.append(), False)
        self.assertEqual(self.fixture.snapshot(), before)
        self.assertIs(self.append(), True)
        self.assertIs(self.verify(), True)

    def test_both_source_writers_blocked_through_post_audit(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.seal(), True)
        self.fixture.advance()
        a = self.fixture.common()
        paths = (a["journal"], a["ledger"])
        original = self.runner._v286_audit_locked
        checks = []
        def check(db, **kwargs):
            if kwargs["exact"]:
                self.assertTrue(db.in_transaction)
                for path in paths:
                    with closing(sqlite3.connect(path, timeout=0, isolation_level=None)) as other:
                        with self.assertRaises(sqlite3.OperationalError):
                            other.execute("BEGIN IMMEDIATE")
                    checks.append(path)
            return original(db, **kwargs)
        with patch.object(self.runner, "_v286_audit_locked", side_effect=check):
            self.assertIs(self.append(), True)
        self.assertEqual(checks, list(paths))
        for path in paths:
            with closing(sqlite3.connect(path, timeout=0, isolation_level=None)) as other:
                other.execute("BEGIN IMMEDIATE")
                other.rollback()
        self.assertIs(self.verify(), True)

    def test_source_lock_failure_cannot_append_and_releases_first_lock(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.seal(), True)
        self.fixture.advance()
        before = self.fixture.snapshot()
        a = self.fixture.common()
        with closing(sqlite3.connect(a["ledger"], isolation_level=None)) as blocker:
            blocker.execute("BEGIN IMMEDIATE")
            self.assertIs(self.append(), False)
            self.assertEqual(self.fixture.snapshot(), before)
            with closing(sqlite3.connect(a["journal"], timeout=0, isolation_level=None)) as other:
                other.execute("BEGIN IMMEDIATE")
                other.rollback()
            blocker.rollback()
        self.assertIs(self.append(), True)

    def test_new_conflict_requires_updated_recovery_decision(self):
        self.assertIs(self.seal(), True)
        self.fixture.advance()
        q = self.fixture.tribunal.quarantine
        first = q.attest.first
        head = first[0][:4] + (hashlib.sha256(b"v287 conflict").digest(),)
        alternate = q.attest.record(head, 1, q.attest.rotation.initial_digest, (), q.attest.origin)
        current = q.record(observed_view=(alternate,))
        self.assertEqual(len(current), 2)
        before = self.fixture.snapshot()
        self.assertIs(self.append(), False)
        self.assertEqual(self.fixture.snapshot(), before)
        self.fixture.tribunal.receipt = self.fixture.tribunal.signed_decision(
            sequence=self.fixture.previous[0]+1, predecessor=self.fixture.previous[1],
            conflicts=current)
        self.assertIs(self.append(), True)
        self.assertIs(self.verify(), True)
        self.assertIs(q.verify(), False)

    def test_migration_postcheck_failure_rolls_back_schema(self):
        before = self.fixture.snapshot()
        original = self.runner._v286_audit_locked
        def reject(db, **kwargs):
            if kwargs.get("barrier"):
                self.assertTrue(db.in_transaction)
                return False
            return original(db, **kwargs)
        with patch.object(self.runner, "_v286_audit_locked", side_effect=reject):
            self.assertIs(self.seal(), False)
        self.assertEqual(self.fixture.snapshot(), before)
        self.assertIs(self.fixture.verify(), True)
        self.assertIs(self.seal(), True)

    def test_barrier_marker_immutable_and_old_copy_rejected(self):
        import sqlite3
        from contextlib import closing
        restored = str(Path(self.fixture.path).with_name("v287-preseal.sqlite"))
        with closing(sqlite3.connect(self.fixture.path)) as src:
            with closing(sqlite3.connect(restored)) as dst:
                src.backup(dst)
        self.assertIs(self.seal(), True)
        self.assertIs(self.verify(recovery=restored), False)
        with closing(sqlite3.connect(self.fixture.path)) as db:
            for sql in ("UPDATE recovery_barrier SET digest=digest",
                        "DELETE FROM recovery_barrier",
                        "INSERT OR REPLACE INTO recovery_barrier SELECT * FROM recovery_barrier"):
                with self.subTest(sql=sql):
                    with self.assertRaises(sqlite3.IntegrityError):
                        db.execute(sql)
                    db.rollback()
        self.assertIs(self.verify(), True)



class IndependentTribunalSuccessionV288Tests(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.barrier = CrossLedgerRecoveryBarrierV287Tests()
        self.barrier.setUp()
        self.addCleanup(self.barrier.doCleanups)
        self.fixture = self.barrier.fixture
        self.tribunal = self.fixture.tribunal
        self.runner = self.fixture.runner
        self.raw = self.tribunal.raw
        self.old = self.tribunal.keys
        self.new = tuple(sorted((Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()),
                                 key=lambda k: hashlib.sha256(self.raw(k)).digest()))
        self.initial_pins = self.pins(self.old)
        self.assertIs(self.barrier.seal(), True)
        a = self.fixture.common()
        self.context = self.runner.v288_tribunal_succession_context(
            self.tribunal.context, a["expected_seal_head"], a["external_final_roster_digest"],
            self.initial_pins, self.fixture.origin)
        self.initial_digest = self.runner.v281_external_roster_digest(
            self.context, 1, self.initial_pins, bytes(32), 1, self.fixture.origin)
        self.transitions = ()
        self.final_digest = self.initial_digest

    def pins(self, keys):
        return tuple(hashlib.sha256(self.raw(k)).digest() for k in keys)

    def transition(self, old, new, epoch, previous, sequence, predecessor):
        digest = self.runner.v281_external_roster_digest(
            self.context, epoch, self.pins(new), previous, sequence, predecessor)
        message = self.runner.v281_external_succession_message(
            self.context, epoch-1, previous, digest)
        return (self.pins(new), sequence, predecessor,
                tuple(self.raw(k) for k in old), tuple(k.sign(message) for k in old),
                tuple(self.raw(k) for k in new), tuple(k.sign(message) for k in new)), digest

    def roster(self, **changes):
        a = dict(context=self.context, seal_head=self.fixture.common()["expected_seal_head"],
                 decision_origin=self.fixture.origin, initial_pins=self.initial_pins,
                 initial_roster_digest=self.initial_digest, transitions=self.transitions,
                 forbidden_pins=(), minimum_epoch=1, minimum_roster_digest=self.initial_digest,
                 final_epoch=len(self.transitions)+1, final_roster_digest=self.final_digest)
        a.update(changes)
        return self.runner.verify_v288_tribunal_succession(**a)

    def verify(self, **changes):
        a = self.fixture.common(
            tribunal_initial_pins=self.initial_pins,
            tribunal_initial_roster_digest=self.initial_digest,
            tribunal_transitions=self.transitions,
            tribunal_minimum_epoch=len(self.transitions)+1,
            tribunal_minimum_roster_digest=self.final_digest,
            tribunal_final_epoch=len(self.transitions)+1,
            tribunal_final_roster_digest=self.final_digest)
        a.update(changes)
        return self.runner.verify_v288_recovery_authority(**a)

    def rotate(self, *, keys=None, predecessor=None, effective_sequence=2):
        import sqlite3
        from contextlib import closing
        previous = self.fixture.head()
        t, d = self.transition(self.old, self.new, 2, self.initial_digest,
            effective_sequence, previous[1] if predecessor is None else predecessor)
        self.transitions, self.final_digest = (t,), d
        self.fixture.advance(keys=self.new if keys is None else keys)
        r = self.tribunal.receipt
        head = self.fixture.head()
        # Synthetic historical evidence import; v288 has no rotating writer.
        with closing(sqlite3.connect(self.fixture.path)) as db:
            with db:
                db.execute("INSERT INTO recovery_history VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (*head, previous[1], b"".join(r["conflict_digests"]),
                     r["decision"], r["plan_digest"], *r["tribunal_keys"],
                     *r["tribunal_signatures"]))
                db.execute("UPDATE recovery_head SET sequence=?,digest=? WHERE singleton=1", head)

    def test_initial_authority_and_independent_anchors(self):
        before = self.fixture.snapshot()
        self.assertIs(self.verify(), True)
        self.assertEqual(self.fixture.snapshot(), before)
        self.assertIs(self.verify(tribunal_initial_roster_digest=bytes(32)), False)
        self.assertIs(self.verify(tribunal_final_roster_digest=bytes(32)), False)

    def test_valid_rotation_preserves_history_and_quarantine(self):
        before = self.fixture.snapshot()
        self.rotate()
        after = self.fixture.snapshot()
        self.assertIs(self.verify(), True)
        self.assertEqual(self.fixture.snapshot(), after)
        self.assertEqual(after[2][0], before[2][0])
        self.assertIs(self.barrier.verify(), False)
        self.assertIs(self.tribunal.quarantine.verify(), False)

    def test_retired_keys_cannot_issue_new_recovery_decisions(self):
        self.rotate(keys=self.old)
        self.assertIsNotNone(self.roster())
        self.assertIs(self.verify(), False)

    def test_wrong_predecessor_and_future_activation_rejected(self):
        self.rotate(predecessor=bytes(32))
        self.assertIsNotNone(self.roster())
        self.assertIs(self.verify(), False)
        t, d = self.transition(self.old, self.new, 2, self.initial_digest,
                               3, self.fixture.previous[1])
        self.assertIs(self.verify(tribunal_transitions=(t,),
            tribunal_minimum_roster_digest=d, tribunal_final_roster_digest=d), False)

    def test_four_signatures_minimum_epoch_and_context_binding(self):
        t, d = self.transition(self.old, self.new, 2, self.initial_digest,
                               2, self.fixture.head()[1])
        self.transitions, self.final_digest = (t,), d
        self.assertIsNotNone(self.roster())
        for field in (4, 6):
            for index in range(2):
                bad = list(t)
                signatures = list(bad[field])
                signatures[index] = bytes(64)
                bad[field] = tuple(signatures)
                with self.subTest(field=field, index=index):
                    self.assertIsNone(self.roster(transitions=(tuple(bad),)))
        self.assertIsNone(self.roster(minimum_epoch=2))
        self.assertIsNone(self.roster(context=bytes(32)))
        self.assertIsNone(self.roster(forbidden_pins=(self.pins(self.new)[0],)))

    def test_permanent_revocation_prevents_return(self):
        t, d = self.transition(self.old, self.new, 2, self.initial_digest,
                               2, self.fixture.head()[1])
        reverse, final = self.transition(self.new, self.old, 3, d, 3,
                                         hashlib.sha256(b"next recovery").digest())
        self.transitions, self.final_digest = (t, reverse), final
        self.assertIsNone(self.roster())

    def test_historical_attestation_keys_cannot_become_tribunal(self):
        self.new = self.tribunal.quarantine.attest.keys
        self.rotate()
        self.assertIsNotNone(self.roster())
        self.assertIs(self.verify(), False)



class AtomicTribunalRotationV289Tests(unittest.TestCase):
    def setUp(self):
        self.authority = IndependentTribunalSuccessionV288Tests()
        self.authority.setUp()
        self.addCleanup(self.authority.doCleanups)
        self.fixture = self.authority.fixture
        self.runner = self.authority.runner

    def common(self):
        a = self.authority
        return self.fixture.common(
            tribunal_initial_pins=a.initial_pins,
            tribunal_initial_roster_digest=a.initial_digest,
            tribunal_transitions=a.transitions,
            tribunal_minimum_epoch=len(a.transitions)+1,
            tribunal_minimum_roster_digest=a.final_digest,
            tribunal_final_epoch=len(a.transitions)+1,
            tribunal_final_roster_digest=a.final_digest)

    def seal(self, **changes):
        a = self.common()
        a.update(changes)
        return self.runner.seal_v289_tribunal_journal(**a)

    def verify(self, **changes):
        a = self.common()
        a.update(changes)
        return self.runner.verify_v289_tribunal_journal(**a)

    def append(self, **changes):
        a = self.common()
        a.update(previous_recovery_head=self.fixture.previous,
                 previous_tribunal_roster_digest=self.prior_roster)
        a.update(changes)
        return self.runner.append_v289_recovery_decision(**a)

    def prepare_rotation(self, *, retired=False):
        a = self.authority
        self.prior_roster = a.final_digest
        t, d = a.transition(a.old, a.new, 2, a.initial_digest, 2, self.fixture.head()[1])
        a.transitions, a.final_digest = (t,), d
        self.fixture.advance(keys=a.old if retired else a.new)

    def snapshot(self):
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.fixture.path)) as db:
            return tuple(tuple(db.execute("SELECT * FROM " + table + " ORDER BY 1"))
                         for table in ("recovery_root", "recovery_head", "recovery_history",
                                       "recovery_barrier", "tribunal_succession_root",
                                       "tribunal_succession"))

    def test_migration_rotation_and_following_decision(self):
        before = self.fixture.snapshot()
        self.assertIs(self.verify(), False)
        self.assertIs(self.seal(), True)
        self.assertEqual(self.fixture.snapshot(), before)
        self.assertIs(self.verify(), True)
        self.assertIs(self.seal(), False)
        self.prepare_rotation()
        self.assertIs(self.authority.barrier.append(), False)
        self.assertIs(self.append(), True)
        self.assertIs(self.verify(), True)
        rotated = self.snapshot()
        self.assertEqual(rotated[2][0], before[2][0])
        self.assertEqual(len(rotated[5]), 1)
        self.prior_roster = self.authority.final_digest
        self.fixture.advance(keys=self.authority.new, decision="KEEP_QUARANTINE")
        self.assertIs(self.append(), True)
        self.assertIs(self.verify(), True)
        self.assertEqual(self.snapshot()[5], rotated[5])
        self.assertIs(self.fixture.tribunal.quarantine.verify(), False)

    def test_retired_signers_and_wrong_prior_anchor_rejected(self):
        self.assertIs(self.seal(), True)
        before = self.snapshot()
        self.prepare_rotation(retired=True)
        self.assertIs(self.append(), False)
        self.assertEqual(self.snapshot(), before)
        self.fixture.tribunal.receipt = self.fixture.tribunal.signed_decision(
            keys=self.authority.new, sequence=2, predecessor=self.fixture.previous[1])
        self.assertIs(self.append(previous_tribunal_roster_digest=bytes(32)), False)
        self.assertEqual(self.snapshot(), before)
        self.assertIs(self.append(), True)

    def test_post_audit_failure_rolls_back_both_evidence_and_decision(self):
        self.assertIs(self.seal(), True)
        before = self.snapshot()
        self.prepare_rotation()
        original = self.runner._v289_evidence_locked
        def reject(db, initial_digest, transitions):
            if transitions:
                self.assertTrue(db.in_transaction)
                self.assertEqual(db.execute("SELECT COUNT(*) FROM tribunal_succession").fetchone(), (1,))
                self.assertEqual(db.execute("SELECT COUNT(*) FROM recovery_history").fetchone(), (2,))
                self.assertIs(original(db, initial_digest, transitions), True)
                return False
            return original(db, initial_digest, transitions)
        with patch.object(self.runner, "_v289_evidence_locked", side_effect=reject):
            self.assertIs(self.append(), False)
        self.assertEqual(self.snapshot(), before)
        self.assertIs(self.append(), True)
        self.assertIs(self.verify(), True)

    def test_competing_rotations_commit_only_once(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        self.assertIs(self.seal(), True)
        self.prepare_rotation()
        barrier = Barrier(2, timeout=10)
        def submit():
            barrier.wait()
            return self.append()
        with ThreadPoolExecutor(max_workers=2) as pool:
            a, b = pool.submit(submit), pool.submit(submit)
            self.assertEqual(sorted((a.result(timeout=30), b.result(timeout=30))), [False, True])
        self.assertEqual(len(self.snapshot()[5]), 1)
        self.assertIs(self.verify(), True)

    def test_source_writers_remain_reserved_during_rotation(self):
        import sqlite3
        from contextlib import closing
        self.assertIs(self.seal(), True)
        self.prepare_rotation()
        original = self.runner._v289_evidence_locked
        checked = []
        def check(db, initial_digest, transitions):
            if transitions:
                for path in (self.common()["journal"], self.common()["ledger"]):
                    with closing(sqlite3.connect(path, timeout=0, isolation_level=None)) as other:
                        with self.assertRaises(sqlite3.OperationalError):
                            other.execute("BEGIN IMMEDIATE")
                    checked.append(path)
            return original(db, initial_digest, transitions)
        with patch.object(self.runner, "_v289_evidence_locked", side_effect=check):
            self.assertIs(self.append(), True)
        self.assertEqual(len(checked), 2)
        self.assertIs(self.verify(), True)

    def test_immutable_successions_and_old_snapshot_denied(self):
        import sqlite3
        from contextlib import closing
        restored = str(Path(self.fixture.path).with_name("v289-preseal.sqlite"))
        with closing(sqlite3.connect(self.fixture.path)) as src:
            with closing(sqlite3.connect(restored)) as dst:
                src.backup(dst)
        self.assertIs(self.seal(), True)
        self.assertIs(self.verify(recovery=restored), False)
        self.prepare_rotation()
        self.assertIs(self.append(), True)
        before = self.snapshot()
        with closing(sqlite3.connect(self.fixture.path)) as db:
            for table, field in (("tribunal_succession_root", "digest"),
                                 ("tribunal_succession", "evidence")):
                for sql in ("UPDATE " + table + " SET " + field + "=" + field,
                            "DELETE FROM " + table,
                            "INSERT OR REPLACE INTO " + table + " SELECT * FROM " + table):
                    with self.subTest(sql=sql):
                        with self.assertRaises(sqlite3.IntegrityError):
                            db.execute(sql)
                        db.rollback()
        self.assertEqual(self.snapshot(), before)
        self.assertIs(self.verify(), True)

    def test_failed_migration_rolls_back_catalog(self):
        before = self.fixture.snapshot()
        with patch.object(self.runner, "_v289_evidence_locked", return_value=False):
            self.assertIs(self.seal(), False)
        self.assertEqual(self.fixture.snapshot(), before)
        self.assertIs(self.authority.verify(), True)
        self.assertIs(self.seal(), True)



class IndependentRecoveryAuthorityCheckpointV290Tests(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.atomic = AtomicTribunalRotationV289Tests()
        self.atomic.setUp()
        self.addCleanup(self.atomic.doCleanups)
        self.runner = self.atomic.runner
        self.authority = self.atomic.authority
        self.fixture = self.atomic.fixture
        self.raw = self.authority.raw
        self.keys = tuple(sorted((Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()),
                                 key=lambda k: hashlib.sha256(self.raw(k)).digest()))
        self.pins = self.authority.pins(self.keys)
        self.origin = hashlib.sha256(b"synthetic recovery authority checkpoint origin").digest()
        self.context = self.runner.v290_checkpoint_context(
            self.authority.context, self.pins, self.origin)
        self.assertIs(self.atomic.seal(), True)
        self.first = self.record(self.fixture.head(), 1, self.authority.initial_digest,
                                 (), self.origin)
        self.primary = (self.first,)
        self.tip = self.digest(self.first)

    def record(self, head, epoch, roster, transitions, predecessor, evidence=None):
        if evidence is None:
            evidence = self.runner.v290_evidence_digest(self.authority.initial_digest, transitions)
        message = self.runner.v290_checkpoint_message(
            self.context, head, epoch, roster, evidence, predecessor)
        return (head, epoch, roster, evidence, predecessor,
                tuple(self.raw(k) for k in self.keys), tuple(k.sign(message) for k in self.keys))

    def digest(self, record):
        return self.runner.v290_checkpoint_digest(
            self.runner.v290_checkpoint_message(self.context, *record[:5]),
            record[5], record[6])

    def audit(self, **changes):
        args = self.atomic.common()
        args.update(checkpoint_pins=self.pins, checkpoint_origin=self.origin,
                    expected_checkpoint_digest=self.tip, primary_checkpoints=self.primary,
                    observed_checkpoints=self.primary)
        args.update(changes)
        return self.runner.audit_v290_recovery_checkpoints(**args)

    def rotate(self):
        self.atomic.prepare_rotation()
        self.assertIs(self.atomic.append(), True)
        second = self.record(self.fixture.head(), 2, self.authority.final_digest,
                             self.authority.transitions, self.tip)
        self.primary += (second,)
        self.tip = self.digest(second)

    def test_verified_history_before_and_after_rotation_is_read_only(self):
        before = self.atomic.snapshot()
        self.assertEqual(self.audit(), "VERIFIED")
        self.assertEqual(self.atomic.snapshot(), before)
        self.rotate()
        after = self.atomic.snapshot()
        self.assertEqual(self.audit(), "VERIFIED")
        self.assertEqual(self.atomic.snapshot(), after)
        self.assertIs(self.fixture.tribunal.quarantine.verify(), False)

    def test_authenticated_historical_split_view(self):
        self.rotate()
        alternate = self.record((1, hashlib.sha256(b"conflicting recovery").digest()),
                                1, self.authority.initial_digest, (), self.origin)
        second = self.record(self.primary[1][0], 2, self.authority.final_digest,
                             self.authority.transitions, self.digest(alternate))
        self.assertEqual(self.audit(observed_checkpoints=(alternate, second)), "QUARANTINE")
        self.assertEqual(self.audit(), "VERIFIED")

    def test_invalid_signature_missing_or_stale_view_denied(self):
        bad = self.first[:6] + ((bytes(64), self.first[6][1]),)
        self.assertEqual(self.audit(observed_checkpoints=(bad,)), "DENY")
        self.assertEqual(self.audit(observed_checkpoints=()), "DENY")
        self.assertEqual(self.audit(expected_checkpoint_digest=bytes(32)), "DENY")
        self.assertEqual(self.audit(checkpoint_origin=bytes(32)), "DENY")
        self.rotate()
        self.assertEqual(self.audit(observed_checkpoints=(self.first,)), "DENY")

    def test_wrong_primary_even_when_signed_cannot_trigger_quarantine(self):
        wrong = self.record((1, bytes(32)), 1, self.authority.initial_digest, (), self.origin)
        self.assertEqual(self.audit(primary_checkpoints=(wrong,),
                                    expected_checkpoint_digest=self.digest(wrong)), "DENY")

    def test_signed_false_transition_evidence_denied(self):
        self.rotate()
        wrong = self.record(self.primary[1][0], 2, self.authority.final_digest,
                            self.authority.transitions, self.digest(self.first),
                            evidence=bytes(32))
        self.assertEqual(self.audit(primary_checkpoints=(self.first, wrong),
                                    observed_checkpoints=(self.first, wrong),
                                    expected_checkpoint_digest=self.digest(wrong)), "DENY")

    def test_checkpoint_keys_separate_from_historical_tribunal(self):
        self.rotate()
        self.keys = self.authority.old
        self.pins = self.authority.pins(self.keys)
        self.context = self.runner.v290_checkpoint_context(
            self.authority.context, self.pins, self.origin)
        first = self.record(self.primary[0][0], 1, self.authority.initial_digest, (), self.origin)
        second = self.record(self.primary[1][0], 2, self.authority.final_digest,
                             self.authority.transitions, self.digest(first))
        self.assertEqual(self.audit(primary_checkpoints=(first, second),
                                    observed_checkpoints=(first, second),
                                    expected_checkpoint_digest=self.digest(second)), "DENY")

    def test_all_three_writer_reservations_held_during_checkpoint_audit(self):
        import sqlite3
        from contextlib import closing
        original = self.runner._v290_checkpoints_locked
        paths = tuple(self.atomic.common()[k] for k in ("journal", "ledger", "recovery"))
        checked = []
        def check(db, **kwargs):
            self.assertTrue(db.in_transaction)
            for path in paths:
                with closing(sqlite3.connect(path, timeout=0, isolation_level=None)) as other:
                    with self.assertRaises(sqlite3.OperationalError):
                        other.execute("BEGIN IMMEDIATE")
                checked.append(path)
            return original(db, **kwargs)
        with patch.object(self.runner, "_v290_checkpoints_locked", side_effect=check):
            self.assertEqual(self.audit(), "VERIFIED")
        self.assertEqual(checked, list(paths))



class DurableRecoveryAuthorityConflictV291Tests(unittest.TestCase):
    def setUp(self):
        self.checkpoint = IndependentRecoveryAuthorityCheckpointV290Tests()
        self.checkpoint.setUp()
        self.addCleanup(self.checkpoint.doCleanups)
        self.atomic = self.checkpoint.atomic
        self.runner = self.checkpoint.runner

    def args(self, **changes):
        c = self.checkpoint
        args = self.atomic.common()
        args.update(checkpoint_pins=c.pins, checkpoint_origin=c.origin,
                    expected_checkpoint_digest=c.tip, primary_checkpoints=c.primary,
                    observed_checkpoints=c.primary)
        args.update(changes)
        return args

    def alternate(self):
        c = self.checkpoint
        return (c.record((1, hashlib.sha256(b"v291 conflicting recovery").digest()),
                         1, c.authority.initial_digest, (), c.origin),)

    def register(self):
        digest = self.runner.record_v291_authority_conflict(
            **self.args(observed_checkpoints=self.alternate()))
        self.assertIs(type(digest), bytes)
        self.assertEqual(len(digest), 32)
        return digest

    def audit(self, digest, **changes):
        args = self.args(expected_conflict_digest=digest)
        args.pop("primary_checkpoints")
        args.pop("observed_checkpoints")
        args.update(changes)
        return self.runner.audit_v291_authority_conflict(**args)

    def test_conflict_persists_and_replays_without_caller_views(self):
        digest = self.register()
        self.assertEqual(self.audit(digest), "QUARANTINE")
        self.assertEqual(self.audit(digest, observed_checkpoints=self.checkpoint.primary),
                         "QUARANTINE")
        self.assertEqual(self.checkpoint.audit(), "DENY")
        self.assertIsNone(self.runner.record_v291_authority_conflict(
            **self.args(observed_checkpoints=self.alternate())))

    def test_valid_equal_and_invalid_views_never_install_freeze(self):
        before = self.atomic.snapshot()
        self.assertIsNone(self.runner.record_v291_authority_conflict(**self.args()))
        a = self.alternate()[0]
        bad = a[:6] + ((bytes(64), a[6][1]),)
        self.assertIsNone(self.runner.record_v291_authority_conflict(
            **self.args(observed_checkpoints=(bad,))))
        self.assertEqual(self.atomic.snapshot(), before)
        self.assertEqual(self.checkpoint.audit(), "VERIFIED")

    def test_external_digest_and_primary_anchor_required(self):
        digest = self.register()
        self.assertEqual(self.audit(None), "DENY")
        self.assertEqual(self.audit(bytes(32)), "DENY")
        self.assertEqual(self.audit(digest, expected_checkpoint_digest=bytes(32)), "DENY")
        self.assertEqual(self.audit(digest), "QUARANTINE")

    def test_immutable_conflict_and_recovery_write_freeze(self):
        import sqlite3
        from contextlib import closing
        digest = self.register()
        path = self.args()["recovery"]
        with closing(sqlite3.connect(path, isolation_level=None)) as db:
            for sql in (
                "DELETE FROM authority_conflict",
                "UPDATE authority_conflict SET digest=digest",
                "INSERT OR REPLACE INTO authority_conflict SELECT * FROM authority_conflict",
                "UPDATE recovery_head SET sequence=sequence",
                "DELETE FROM recovery_head",
                "INSERT OR REPLACE INTO recovery_head SELECT * FROM recovery_head",
                "INSERT OR REPLACE INTO recovery_history SELECT * FROM recovery_history",
                "INSERT INTO tribunal_succession VALUES (2, x'00')",
            ):
                with self.subTest(sql=sql):
                    with self.assertRaises(sqlite3.IntegrityError):
                        db.execute(sql)
        self.assertEqual(self.audit(digest), "QUARANTINE")

    def test_old_append_path_refuses_frozen_catalog(self):
        digest = self.register()
        self.atomic.prepare_rotation()
        self.assertIs(self.atomic.append(), False)
        # Reconstruct the frozen pre-rotation anchor via the original fixture
        # only in the preceding tests; this assertion exercises the old writer.
        self.assertEqual(len(digest), 32)

    def test_catalog_tampering_is_denied(self):
        import sqlite3
        from contextlib import closing
        digest = self.register()
        with closing(sqlite3.connect(self.args()["recovery"], isolation_level=None)) as db:
            db.execute("DROP TRIGGER authority_conflict_delete")
        self.assertEqual(self.audit(digest), "DENY")
        self.assertEqual(self.checkpoint.audit(), "DENY")

    def test_atomic_install_failure_does_not_leave_partial_freeze(self):
        before = self.atomic.snapshot()
        with patch.object(self.runner, "_V291_SQL",
                          self.runner._V291_SQL + ("CREATE TABLE recovery_head (x)",)):
            self.assertIsNone(self.runner.record_v291_authority_conflict(
                **self.args(observed_checkpoints=self.alternate())))
        self.assertEqual(self.atomic.snapshot(), before)
        self.assertEqual(self.checkpoint.audit(), "VERIFIED")

    def test_historical_conflict_evidence_roundtrip_and_bounds(self):
        c = self.checkpoint
        c.rotate()
        alternate = c.record((1, hashlib.sha256(b"historical split").digest()),
                             1, c.authority.initial_digest, (), c.origin)
        second = c.record(c.primary[1][0], 2, c.authority.final_digest,
                          c.authority.transitions, c.digest(alternate))
        views = (c.primary, (alternate, second))
        payload = self.runner._v291_encode_conflict(*views)
        self.assertEqual(self.runner._v291_decode_conflict(payload), views)
        for malformed in (payload[:-1], payload + b"x", bytes(8)):
            with self.assertRaises(ValueError):
                self.runner._v291_decode_conflict(malformed)
        digest = self.runner.record_v291_authority_conflict(
            **self.args(observed_checkpoints=views[1]))
        self.assertIs(type(digest), bytes)
        self.assertEqual(self.audit(digest), "QUARANTINE")



class ExternalConflictCustodyV292Tests(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.local = DurableRecoveryAuthorityConflictV291Tests()
        self.local.setUp()
        self.addCleanup(self.local.doCleanups)
        self.runner = self.local.runner
        self.c = self.local.checkpoint
        self.observed = self.local.alternate()
        self.conflict = self.runner._v291_conflict_digest(
            self.c.context, self.runner._v291_encode_conflict(self.c.primary, self.observed))
        self.keys = tuple(sorted((Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()),
                                 key=lambda k: hashlib.sha256(self.c.raw(k)).digest()))
        self.receipt = self.sign(self.keys)

    def sign(self, keys, **changes):
        raw = tuple(self.c.raw(k) for k in keys)
        pins = tuple(hashlib.sha256(k).digest() for k in raw)
        fields = dict(context=self.c.context, head=self.c.fixture.head(),
                      primary_digest=self.c.tip, conflict_digest=self.conflict, pins=pins)
        fields.update(changes)
        message = self.runner.v292_custody_message(**fields)
        sigs = tuple(k.sign(message) for k in keys)
        return dict(custody_pins=pins, custody_keys=raw, custody_signatures=sigs,
                    expected_custody_digest=self.runner.v292_custody_digest(message, raw, sigs))

    def args(self, **changes):
        a = self.local.args(observed_checkpoints=self.observed,
                            expected_conflict_digest=self.conflict)
        a.update(self.receipt)
        a.update(changes)
        return a

    def audit(self, **changes):
        a = self.args()
        a.pop("primary_checkpoints")
        a.pop("observed_checkpoints")
        a.update(changes)
        return self.runner.audit_v292_external_conflict(**a)

    def restore(self, **changes):
        return self.runner.restore_v292_external_conflict(**self.args(**changes))

    def test_external_receipt_reconciles_existing_conflict_read_only(self):
        self.assertEqual(self.local.register(), self.conflict)
        before = self.local.atomic.snapshot()
        self.assertEqual(self.audit(), "QUARANTINE")
        self.assertEqual(self.local.atomic.snapshot(), before)
        self.assertIsNone(self.restore())

    def test_rollback_copy_denied_then_exact_freeze_reinstalled(self):
        import sqlite3
        from contextlib import closing
        path = self.args()["recovery"]
        restored = str(Path(path).with_name("v292-pre-conflict.sqlite"))
        with closing(sqlite3.connect(path)) as src:
            with closing(sqlite3.connect(restored)) as dst:
                src.backup(dst)
        self.assertEqual(self.local.register(), self.conflict)
        self.assertEqual(self.audit(recovery=restored), "DENY")
        self.assertEqual(self.restore(recovery=restored), self.conflict)
        self.assertEqual(self.audit(recovery=restored), "QUARANTINE")
        with closing(sqlite3.connect(restored)) as db:
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("UPDATE recovery_head SET sequence=sequence")

    def test_invalid_or_missing_receipt_never_installs_freeze(self):
        before = self.local.atomic.snapshot()
        for changes in (dict(expected_custody_digest=None),
                        dict(expected_custody_digest=bytes(32)),
                        dict(custody_signatures=(bytes(64), self.receipt["custody_signatures"][1])),
                        dict(custody_keys=tuple(reversed(self.receipt["custody_keys"])))):
            self.assertIsNone(self.restore(**changes))
        self.assertEqual(self.local.atomic.snapshot(), before)
        self.assertEqual(self.c.audit(), "VERIFIED")

    def test_receipt_bound_to_context_head_primary_and_conflict(self):
        for changes in (dict(context=bytes(32)), dict(head=(1, bytes(32))),
                        dict(primary_digest=bytes(32)), dict(conflict_digest=bytes(32))):
            self.assertIsNone(self.restore(**self.sign(self.keys, **changes)))
        self.assertEqual(self.c.audit(), "VERIFIED")

    def test_checkpoint_keys_cannot_act_as_external_custodians(self):
        self.assertIsNone(self.restore(**self.sign(self.c.keys)))
        self.assertEqual(self.c.audit(), "VERIFIED")

    def test_external_receipt_does_not_replace_original_conflict_evidence(self):
        wrong = self.c.record((1, hashlib.sha256(b"another split").digest()),
                              1, self.c.authority.initial_digest, (), self.c.origin)
        self.assertIsNone(self.restore(observed_checkpoints=(wrong,)))
        self.assertIsNone(self.restore(observed_checkpoints=self.c.primary))
        self.assertIsNone(self.restore(observed_checkpoints=None))
        self.assertEqual(self.c.audit(), "VERIFIED")

    def test_restore_keeps_three_writer_reservations(self):
        import sqlite3
        from contextlib import closing
        original = self.runner.verify_v292_custody_receipt
        paths = tuple(self.args()[k] for k in ("journal", "ledger", "recovery"))
        checked = []
        def check(*args, **kwargs):
            for path in paths:
                with closing(sqlite3.connect(path, timeout=0, isolation_level=None)) as db:
                    with self.assertRaises(sqlite3.OperationalError):
                        db.execute("BEGIN IMMEDIATE")
                checked.append(path)
            return original(*args, **kwargs)
        with patch.object(self.runner, "verify_v292_custody_receipt", side_effect=check):
            self.assertEqual(self.restore(), self.conflict)
        self.assertEqual(checked, list(paths))
        self.assertEqual(self.audit(), "QUARANTINE")



class MandatoryExternalConflictFenceV293Tests(unittest.TestCase):
    def setUp(self):
        import pp_recovery_strict_ci_runner as runner
        self.default_gate = runner._v293_legacy_recovery_writes_enabled
        self.external = ExternalConflictCustodyV292Tests()
        self.external.setUp()
        self.addCleanup(self.external.doCleanups)
        self.runner = self.external.runner

    def default_runtime(self):
        return patch.object(self.runner, "_v293_legacy_recovery_writes_enabled",
                            new=self.default_gate)

    def test_default_gate_is_closed_without_configuration(self):
        self.assertIs(self.default_gate(), False)

    def test_all_legacy_public_writers_fail_before_database_access(self):
        a = self.external.args()
        recovery, journal, ledger = (a[k] for k in ("recovery", "journal", "ledger"))
        with self.default_runtime():
            with patch.object(self.runner.sqlite3, "connect") as connect:
                self.assertIs(self.runner.initialize_v286_recovery_journal(
                    recovery, recovery_context=bytes(32), seal_head=(), roster_digest=bytes(32),
                    tribunal_pins=(), decision_origin=bytes(32)), False)
                for name in ("append_v286_recovery_decision", "seal_v287_recovery_barrier",
                             "append_v287_recovery_decision", "seal_v289_tribunal_journal",
                             "append_v289_recovery_decision", "append_v293_recovery_decision"):
                    with self.subTest(name=name):
                        self.assertIs(getattr(self.runner, name)(recovery, journal, ledger,
                                      **{k: v for k, v in a.items()
                                         if k not in ("recovery", "journal", "ledger")}), False)
                connect.assert_not_called()

    def test_private_legacy_dispatch_cannot_bypass_default_fence(self):
        a = self.external.args()
        with self.default_runtime():
            with patch.object(self.runner.sqlite3, "connect") as connect:
                for flags in (dict(write=True, migrate=False, barrier=False),
                              dict(write=False, migrate=True, barrier=True)):
                    self.assertIs(self.runner._v286_run(**a, **flags), False)
                for operation in ("seal", "append"):
                    self.assertIs(self.runner._v287_guarded(**a, operation=operation), False)
                    self.assertIs(self.runner._v289_run(**a, operation=operation), False)
                connect.assert_not_called()

    def test_valid_external_receipt_does_not_authorize_decision_write(self):
        self.assertEqual(self.external.local.register(), self.external.conflict)
        before = self.external.local.atomic.snapshot()
        with self.default_runtime():
            self.assertEqual(self.runner.evaluate_v293_recovery_fence(**self.external.args()),
                             "QUARANTINE")
            self.assertIs(self.runner.append_v293_recovery_decision(**self.external.args()), False)
        self.assertEqual(self.external.local.atomic.snapshot(), before)

    def test_rollback_database_stays_denied_until_exact_freeze_restoration(self):
        import sqlite3
        from contextlib import closing
        original = self.external.args()["recovery"]
        restored = str(Path(original).with_name("v293-pre-conflict.sqlite"))
        with closing(sqlite3.connect(original)) as src:
            with closing(sqlite3.connect(restored)) as dst:
                src.backup(dst)
        self.assertEqual(self.external.local.register(), self.external.conflict)
        a = self.external.args(recovery=restored)
        with self.default_runtime():
            self.assertEqual(self.runner.evaluate_v293_recovery_fence(**a), "DENY")
            self.assertIs(self.runner.append_v289_recovery_decision(**a), False)
            self.assertIs(self.runner.append_v293_recovery_decision(**a), False)
            self.assertEqual(self.runner.restore_v292_external_conflict(**a),
                             self.external.conflict)
            self.assertEqual(self.runner.evaluate_v293_recovery_fence(**a), "QUARANTINE")
            self.assertIs(self.runner.append_v293_recovery_decision(**a), False)

    def test_missing_receipt_and_exception_fail_closed(self):
        self.assertEqual(self.external.local.register(), self.external.conflict)
        with self.default_runtime():
            self.assertEqual(self.runner.evaluate_v293_recovery_fence(
                **self.external.args(expected_custody_digest=None)), "DENY")
            with patch.object(self.runner, "audit_v292_external_conflict",
                              side_effect=RuntimeError("unavailable custody")):
                self.assertEqual(self.runner.evaluate_v293_recovery_fence(
                    **self.external.args()), "DENY")



class IndependentRuntimeFenceAttestationV294Tests(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.fence = MandatoryExternalConflictFenceV293Tests()
        self.fence.setUp()
        self.addCleanup(self.fence.doCleanups)
        self.external = self.fence.external
        self.runner = self.fence.runner
        self.assertEqual(self.external.local.register(), self.external.conflict)
        self.keys = tuple(sorted((Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()),
                                 key=lambda k: hashlib.sha256(self.external.c.raw(k)).digest()))
        self.source = hashlib.sha256(Path(self.runner.__file__).read_bytes()).digest()
        self.receipt = self.sign(self.keys)

    def sign(self, keys, **changes):
        raw = tuple(self.external.c.raw(k) for k in keys)
        pins = tuple(hashlib.sha256(k).digest() for k in raw)
        fields = dict(revision="a"*40, protocol=294, source_digest=self.source,
                      challenge=hashlib.sha256(b"synthetic independent challenge").digest(),
                      pins=pins)
        fields.update(changes)
        message = self.runner.v294_runtime_message(
            self.external.c.context, self.external.receipt["expected_custody_digest"], **fields)
        signatures = tuple(k.sign(message) for k in keys)
        return dict(fields, keys=raw, signatures=signatures,
                    expected_digest=self.runner.v294_runtime_digest(message, raw, signatures))

    def audit(self, evidence):
        return self.runner.evaluate_v294_attested_recovery_fence(
            **self.external.args(runtime_evidence=evidence))

    def test_exact_source_and_active_fence_with_independent_receipt(self):
        with self.fence.default_runtime():
            self.assertIs(self.runner._v294_active_source_matches(self.source), True)
            self.assertEqual(self.audit(self.receipt), "QUARANTINE")
            self.assertIs(self.runner.append_v293_recovery_decision(**self.external.args()), False)

    def test_missing_or_changed_trusted_fields_denied(self):
        with self.fence.default_runtime():
            self.assertEqual(self.audit(None), "DENY")
            for changes in (dict(revision="b"*40), dict(protocol=293),
                            dict(source_digest=bytes(32)),
                            dict(challenge=hashlib.sha256(b"new challenge").digest()),
                            dict(expected_digest=bytes(32)),
                            dict(signatures=(bytes(64), self.receipt["signatures"][1]))):
                with self.subTest(changes=changes):
                    self.assertEqual(self.audit(dict(self.receipt, **changes)), "DENY")

    def test_even_signed_wrong_source_and_old_protocol_denied(self):
        with self.fence.default_runtime():
            self.assertEqual(self.audit(self.sign(self.keys, source_digest=bytes(32))), "DENY")
            with self.assertRaises(ValueError):
                self.sign(self.keys, protocol=293)

    def test_runtime_signers_independent_of_custody_and_checkpoints(self):
        with self.fence.default_runtime():
            for keys in (self.external.keys, self.external.c.keys):
                self.assertEqual(self.audit(self.sign(keys)), "DENY")

    def test_live_gate_and_writer_function_rebinding_detected(self):
        # The historical fixture uses a mock gate; it must never attest.
        self.assertEqual(self.audit(self.receipt), "DENY")
        with self.fence.default_runtime():
            with patch.object(self.runner, "append_v293_recovery_decision",
                              new=lambda *a, **k: True):
                self.assertEqual(self.audit(self.receipt), "DENY")
            self.assertEqual(self.audit(self.receipt), "QUARANTINE")

    def test_live_dispatch_defaults_tampering_detected(self):
        with self.fence.default_runtime():
            fn = self.runner._v289_run
            old = fn.__kwdefaults__
            try:
                fn.__kwdefaults__ = dict(old, runtime_evidence=True)
                self.assertEqual(self.audit(self.receipt), "DENY")
            finally:
                fn.__kwdefaults__ = old
            self.assertEqual(self.audit(self.receipt), "QUARANTINE")

    def test_source_file_replacement_denied_without_executing_replacement(self):
        with TemporaryDirectory() as directory:
            altered = Path(directory) / "replacement.py"
            altered.write_text("raise RuntimeError('must never execute')", encoding="utf-8")
            with self.fence.default_runtime():
                with patch.object(self.runner, "__file__", str(altered)):
                    self.assertEqual(self.audit(self.receipt), "DENY")
                self.assertEqual(self.audit(self.receipt), "QUARANTINE")



class DurableRuntimeChallengeV295Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = IndependentRuntimeFenceAttestationV294Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runner = self.fixture.runner
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = str(Path(self.directory.name) / "runtime-challenges.sqlite")
        Path(self.path).touch()
        self.root = hashlib.sha256(b"synthetic independently provisioned journal root").digest()
        self.head = self.runner.initialize_v295_challenge_journal(self.path, self.root)
        self.assertEqual(self.head, (0, self.root))

    def consume(self, evidence=None, **changes):
        evidence = self.fixture.receipt if evidence is None else evidence
        args = self.fixture.external.args(runtime_evidence=evidence,
            challenge_journal=self.path, challenge_root=self.root,
            challenge_head=self.head, expected_challenge=evidence["challenge"])
        args.update(changes)
        return self.runner.consume_v295_attested_recovery_challenge(**args)

    def test_consumed_challenge_cannot_replay_even_with_current_head(self):
        with self.fixture.fence.default_runtime():
            verdict, head = self.consume()
            self.assertEqual(verdict, "QUARANTINE")
            self.assertEqual(head[0], 1)
            self.assertEqual(self.consume(), ("DENY", None))
            self.assertEqual(self.consume(challenge_head=head), ("DENY", None))
            fresh = self.fixture.sign(self.fixture.keys,
                challenge=hashlib.sha256(b"new independent challenge").digest())
            verdict, second = self.consume(fresh, challenge_head=head)
            self.assertEqual(verdict, "QUARANTINE")
            self.assertEqual(second[0], 2)
            self.assertIs(self.runner.append_v293_recovery_decision(
                **self.fixture.external.args()), False)

    def test_invalid_evidence_or_external_challenge_does_not_consume(self):
        with self.fixture.fence.default_runtime():
            self.assertEqual(self.consume(expected_challenge=b"x"*32), ("DENY", None))
            bad = dict(self.fixture.receipt, expected_digest=bytes(32))
            self.assertEqual(self.consume(bad), ("DENY", None))
            self.assertEqual(self.consume()[0], "QUARANTINE")

    def test_rollback_copy_denied_against_current_external_head(self):
        import sqlite3
        from contextlib import closing
        restored = str(Path(self.directory.name) / "rollback.sqlite")
        with closing(sqlite3.connect(self.path)) as src:
            with closing(sqlite3.connect(restored)) as dst:
                src.backup(dst)
        with self.fixture.fence.default_runtime():
            verdict, head = self.consume()
            self.assertEqual(verdict, "QUARANTINE")
            self.assertEqual(self.consume(challenge_journal=restored, challenge_head=head),
                             ("DENY", None))

    def test_wrong_root_missing_file_and_alias_denied(self):
        missing = str(Path(self.directory.name) / "missing.sqlite")
        with self.fixture.fence.default_runtime():
            for changes in (dict(challenge_root=b"x"*32),
                            dict(challenge_journal=missing),
                            dict(challenge_journal=self.fixture.external.args()["recovery"])):
                self.assertEqual(self.consume(**changes), ("DENY", None))
            self.assertFalse(Path(missing).exists())
            self.assertEqual(self.consume()[0], "QUARANTINE")

    def test_immutable_records_and_catalog_tampering(self):
        import sqlite3
        from contextlib import closing
        with self.fixture.fence.default_runtime():
            verdict, head = self.consume()
            self.assertEqual(verdict, "QUARANTINE")
            with closing(sqlite3.connect(self.path)) as db:
                for sql in ("UPDATE runtime_challenge SET receipt=receipt",
                            "DELETE FROM runtime_challenge",
                            "INSERT OR REPLACE INTO runtime_challenge SELECT * FROM runtime_challenge",
                            "DELETE FROM runtime_challenge_root"):
                    with self.assertRaises(sqlite3.IntegrityError):
                        db.execute(sql)
                db.rollback()
                db.execute("DROP TRIGGER runtime_challenge_no_delete")
                db.commit()
            fresh = self.fixture.sign(self.fixture.keys,
                challenge=hashlib.sha256(b"after tampering").digest())
            self.assertEqual(self.consume(fresh, challenge_head=head), ("DENY", None))

    def test_competing_consumers_only_one_commits(self):
        from concurrent.futures import ThreadPoolExecutor
        with self.fixture.fence.default_runtime():
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda _: self.consume(), (1, 2)))
            self.assertEqual(sorted(v for v, _ in results), ["DENY", "QUARANTINE"])

    def test_existing_journal_cannot_be_reinitialized(self):
        self.assertIsNone(self.runner.initialize_v295_challenge_journal(self.path, self.root))
        with self.fixture.fence.default_runtime():
            self.assertEqual(self.consume()[0], "QUARANTINE")



class IndependentChallengeAuthorityV296Tests(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.local = DurableRuntimeChallengeV295Tests()
        self.local.setUp()
        self.addCleanup(self.local.doCleanups)
        self.fixture = self.local.fixture
        self.runner = self.fixture.runner
        self.context = self.fixture.external.c.context
        self.custody = self.fixture.external.receipt["expected_custody_digest"]
        self.root, self.head = self.local.root, self.local.head
        self.raw = self.fixture.external.c.raw
        self.anchor_keys = self.sorted_keys((Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()))
        self.issue_keys = self.sorted_keys((Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()))

    def sorted_keys(self, keys):
        return tuple(sorted(keys, key=lambda k: hashlib.sha256(self.raw(k)).digest()))

    def pins(self, keys):
        return tuple(hashlib.sha256(self.raw(k)).digest() for k in keys)

    def signed(self, message, keys):
        raw = tuple(self.raw(k) for k in keys)
        signatures = tuple(k.sign(message) for k in keys)
        return dict(pins=self.pins(keys), keys=raw, signatures=signatures,
                    expected_digest=self.runner.v296_authority_digest(message, raw, signatures))

    def anchor(self, head, keys=None, root=None):
        keys = self.anchor_keys if keys is None else keys
        root = self.root if root is None else root
        return self.signed(self.runner.v296_anchor_message(
            self.context, self.custody, root, head, self.pins(keys)), keys)

    def authority(self, head, evidence, anchor_keys=None, issue_keys=None):
        anchor = self.anchor(head, anchor_keys)
        keys = self.issue_keys if issue_keys is None else issue_keys
        runtime_message = self.runner.v294_runtime_message(self.context, self.custody,
            **{k: evidence[k] for k in ("revision", "protocol", "source_digest", "challenge", "pins")})
        issue = self.signed(self.runner.v296_issuance_message(self.context, self.custody,
            self.root, head, anchor["expected_digest"], runtime_message, self.pins(keys)), keys)
        return dict(anchor=anchor, issuance=issue)

    def consume(self, evidence=None, head=None, **changes):
        evidence = self.fixture.receipt if evidence is None else evidence
        head = self.head if head is None else head
        args = self.fixture.external.args(runtime_evidence=evidence,
            challenge_journal=self.local.path, challenge_root=self.root,
            challenge_head=head, expected_challenge=evidence["challenge"],
            challenge_authority=self.authority(head, evidence))
        args.update(changes)
        return self.runner.consume_v296_issued_recovery_challenge(**args)

    def audit(self, head, anchor):
        return self.runner.audit_v296_published_challenge_head(self.local.path,
            context=self.context, custody_digest=self.custody, root=self.root,
            head=head, anchor=anchor, forbidden_pins=self.fixture.receipt["pins"])

    def test_signed_issuance_consumption_and_external_head_reconciliation(self):
        with self.fixture.fence.default_runtime():
            evidence = self.fixture.receipt
            authority = self.authority(self.head, evidence)
            verdict, head = self.consume(challenge_authority=authority)
            self.assertEqual(verdict, "QUARANTINE")
            self.assertEqual(head[0], 1)
            combined = hashlib.sha256(b"PALACO-PP:ISSUED-CHALLENGE-CONSUMPTION:v296\x00" +
                authority["anchor"]["expected_digest"] + authority["issuance"]["expected_digest"] +
                evidence["expected_digest"]).digest()
            self.assertEqual(head[1], self.runner._v295_step(
                self.root, 1, evidence["challenge"], combined))
            self.assertIs(self.audit(head, self.anchor(head)), True)
            self.assertIs(self.audit(self.head, self.anchor(self.head)), False)
            self.assertEqual(self.consume(), ("DENY", None))
            self.assertIs(self.runner.append_v293_recovery_decision(
                **self.fixture.external.args()), False)

    def test_missing_and_modified_authority_denied_without_consumption(self):
        evidence = self.fixture.receipt
        authority = self.authority(self.head, evidence)
        with self.fixture.fence.default_runtime():
            for value in (None, {}, dict(authority, issuance=None),
                          dict(authority, anchor=dict(authority["anchor"], expected_digest=bytes(32))),
                          dict(authority, issuance=dict(authority["issuance"],
                              signatures=(bytes(64), authority["issuance"]["signatures"][1])))):
                self.assertEqual(self.consume(challenge_authority=value), ("DENY", None))
            self.assertIs(self.audit(self.head, self.anchor(self.head)), True)

    def test_issuance_cannot_be_substituted_between_runtime_challenges(self):
        authority = self.authority(self.head, self.fixture.receipt)
        fresh = self.fixture.sign(self.fixture.keys,
            challenge=hashlib.sha256(b"v296 distinct challenge").digest())
        with self.fixture.fence.default_runtime():
            self.assertEqual(self.consume(fresh, challenge_authority=authority), ("DENY", None))
            self.assertEqual(self.consume(fresh)[0], "QUARANTINE")

    def test_all_new_authorities_independent_of_existing_roles_and_each_other(self):
        with self.fixture.fence.default_runtime():
            for keys in (self.fixture.keys, self.fixture.external.keys, self.fixture.external.c.keys):
                self.assertEqual(self.consume(challenge_authority=self.authority(
                    self.head, self.fixture.receipt, anchor_keys=keys)), ("DENY", None))
                self.assertEqual(self.consume(challenge_authority=self.authority(
                    self.head, self.fixture.receipt, issue_keys=keys)), ("DENY", None))
            self.assertEqual(self.consume(challenge_authority=self.authority(
                self.head, self.fixture.receipt, issue_keys=self.anchor_keys)), ("DENY", None))

    def test_previous_signed_head_cannot_be_reused_after_advancement(self):
        with self.fixture.fence.default_runtime():
            verdict, head = self.consume()
            self.assertEqual(verdict, "QUARANTINE")
            fresh = self.fixture.sign(self.fixture.keys,
                challenge=hashlib.sha256(b"v296 next challenge").digest())
            old = self.authority(self.head, fresh)
            self.assertEqual(self.consume(fresh, head=head, challenge_authority=old), ("DENY", None))
            self.assertEqual(self.consume(fresh, head=head)[0], "QUARANTINE")

    def test_publication_anchor_wrong_context_root_or_signature_denied(self):
        anchor = self.anchor(self.head)
        self.assertIs(self.audit(self.head, dict(anchor, expected_digest=bytes(32))), False)
        other_root = hashlib.sha256(b"foreign journal root").digest()
        other_head = (0, other_root)
        self.assertIs(self.audit(self.head, self.anchor(other_head, root=other_root)), False)
        self.assertIs(self.runner.audit_v296_published_challenge_head(self.local.path,
            context=b"x"*32, custody_digest=self.custody, root=self.root, head=self.head,
            anchor=anchor, forbidden_pins=()), False)
        self.assertIs(self.audit(self.head, anchor), True)

    def test_competing_signed_issuance_only_one_consumes_same_head(self):
        from concurrent.futures import ThreadPoolExecutor
        fresh = self.fixture.sign(self.fixture.keys,
            challenge=hashlib.sha256(b"v296 concurrent challenge").digest())
        with self.fixture.fence.default_runtime():
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(self.consume, (self.fixture.receipt, fresh)))
            self.assertEqual(sorted(v for v, _ in results), ["DENY", "QUARANTINE"])


if __name__ == "__main__":
    unittest.main()
