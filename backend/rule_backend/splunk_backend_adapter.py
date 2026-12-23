"""Official pySigma Splunk Backend Adapter and CLI Runner (Phase RULE-3)."""

from datetime import datetime, timezone
import hashlib
import importlib.metadata
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple, Union
import yaml

from backend.rule_backend.backend_models import (
    BackendTranslationResult,
    ConversionStatus,
    PredicateMappingStatus,
    SemanticPredicateMapping,
)


class SplunkBackendAdapter:
    """Adapter wrapping official pySigma Splunk backend and CLI conversion."""

    BACKEND_NAME = "splunk"
    BACKEND_PACKAGE = "pysigma-backend-splunk"

    def __init__(self, default_pipeline: Optional[str] = "sysmon"):
        """Initialize adapter.

        Args:
            default_pipeline: Identifier of the default processing pipeline ('sysmon', 'splunk_windows', 'splunk_cim', or None).
        """
        self.default_pipeline = default_pipeline
        self._backend_version = self._get_package_version(self.BACKEND_PACKAGE)
        self._is_available = self._check_backend_available()

    @property
    def is_available(self) -> bool:
        """True if official pySigma Splunk backend is installed and loadable."""
        return self._is_available

    @property
    def backend_version(self) -> str:
        """Installed version string of pysigma-backend-splunk."""
        return self._backend_version

    @classmethod
    def _get_package_version(cls, package_name: str) -> str:
        """Retrieve installed package version or return 'unknown'."""
        try:
            return importlib.metadata.version(package_name)
        except Exception:
            return "unknown"

    def _check_backend_available(self) -> bool:
        """Verify that SplunkBackend can be imported."""
        try:
            from sigma.backends.splunk import SplunkBackend
            return True
        except ImportError:
            return False

    @classmethod
    def find_sigma_executable(cls) -> Optional[Path]:
        """Resolve the sigma CLI executable relative to active Python interpreter or PATH."""
        interpreter_dir = Path(sys.executable).parent
        # 1. Check in interpreter directory (.venv/Scripts/sigma.exe on Windows, .venv/bin/sigma on POSIX)
        candidate_exe = interpreter_dir / "sigma.exe"
        if candidate_exe.is_file():
            return candidate_exe
        candidate_bin = interpreter_dir / "sigma"
        if candidate_bin.is_file():
            return candidate_bin

        # 2. Check PATH via shutil.which
        which_path = shutil.which("sigma")
        if which_path:
            return Path(which_path).resolve()

        return None

    def _resolve_pipeline(self, pipeline_name: Optional[str]):
        """Resolve a pySigma ProcessingPipeline instance from name."""
        if not pipeline_name:
            return None

        clean_name = pipeline_name.lower().strip()
        if clean_name == "sysmon":
            from sigma.pipelines.sysmon import sysmon_pipeline
            return sysmon_pipeline()

        # Try discovering from installed plugins
        try:
            from sigma.plugins import InstalledSigmaPlugins
            plugins = InstalledSigmaPlugins.autodiscover()
            pipeline_cls = plugins.pipelines.get(clean_name)
            if pipeline_cls:
                return pipeline_cls()
        except Exception:
            pass

        raise ValueError(f"Processing pipeline '{pipeline_name}' could not be resolved.")

    def extract_pipeline_field_mappings(
        self,
        rule_source: Union[str, Path],
        pipeline_name: str = "splunk_cim",
    ) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
        """Extract genuine field mappings tracked by an installed official pySigma processing pipeline.

        Applies the pipeline to the parsed rule and extracts tracked field transformations from
        `pipeline.field_mappings` without manual dictionary fabrication.

        Args:
            rule_source: File path (str/Path) or raw Sigma YAML string.
            pipeline_name: Pipeline identifier (e.g. 'splunk_cim').

        Returns:
            Tuple of (mappings_dict, error_message). If unsupported or failed, returns (None, err).
        """
        yaml_content: str
        if isinstance(rule_source, Path) or (
            isinstance(rule_source, str) and "\n" not in rule_source and Path(rule_source).exists()
        ):
            with open(rule_source, "r", encoding="utf-8") as f:
                yaml_content = f.read()
        else:
            yaml_content = str(rule_source)

        try:
            from sigma.collection import SigmaCollection

            collection = SigmaCollection.from_yaml(yaml_content)
            if not collection.rules:
                return None, "Sigma rule collection contains no rules"
            rule = collection.rules[0]

            pipeline = self._resolve_pipeline(pipeline_name)
            if pipeline is None:
                return None, f"Pipeline '{pipeline_name}' resolved to None"

            pipeline.apply(rule)

            # pipeline.field_mappings maps source_field (str) -> target_fields (Set[str])
            extracted: Dict[str, str] = {}
            for src_field, target_set in getattr(pipeline, "field_mappings", {}).items():
                if target_set:
                    extracted[src_field] = sorted(list(target_set))[0]

            return extracted, None
        except Exception as e:
            return None, str(e)

    def translate(
        self,
        rule_source: Union[str, Path],
        pipeline_name: Optional[str] = "sysmon",
    ) -> BackendTranslationResult:
        """Translate a Sigma rule into Splunk SPL using the official pySigma Splunk backend.

        Args:
            rule_source: File path (str/Path) or raw Sigma YAML string.
            pipeline_name: Processing pipeline to apply ('sysmon', 'splunk_windows', 'splunk_cim', or None).

        Returns:
            BackendTranslationResult model with generated query, hashes, status, and semantic trace.
        """
        yaml_content: str
        source_path: Optional[str] = None

        if isinstance(rule_source, Path) or (
            isinstance(rule_source, str) and "\n" not in rule_source and Path(rule_source).exists()
        ):
            source_path = str(Path(rule_source).resolve())
            with open(rule_source, "r", encoding="utf-8") as f:
                yaml_content = f.read()
        else:
            yaml_content = str(rule_source)

        rule_hash = hashlib.sha256(yaml_content.encode("utf-8")).hexdigest()

        # Check toolchain availability
        if not self._is_available:
            return BackendTranslationResult(
                rule_id="unknown",
                rule_hash=rule_hash,
                source_sigma_path=source_path,
                backend_name=self.BACKEND_NAME,
                backend_package=self.BACKEND_PACKAGE,
                backend_version=self._backend_version,
                processing_pipeline=pipeline_name,
                conversion_status=ConversionStatus.TOOL_UNAVAILABLE,
                conversion_errors=["Official pySigma Splunk backend is not installed."],
            )

        # Parse rule YAML
        try:
            rule_data = yaml.safe_load(yaml_content)
            if not isinstance(rule_data, dict):
                return BackendTranslationResult(
                    rule_id="unknown",
                    rule_hash=rule_hash,
                    source_sigma_path=source_path,
                    backend_name=self.BACKEND_NAME,
                    backend_package=self.BACKEND_PACKAGE,
                    backend_version=self._backend_version,
                    processing_pipeline=pipeline_name,
                    conversion_status=ConversionStatus.FAIL,
                    conversion_errors=["Input is not a valid YAML dictionary."],
                )
            rule_id = str(rule_data.get("id", "unknown"))
        except Exception as e:
            return BackendTranslationResult(
                rule_id="unknown",
                rule_hash=rule_hash,
                source_sigma_path=source_path,
                backend_name=self.BACKEND_NAME,
                backend_package=self.BACKEND_PACKAGE,
                backend_version=self._backend_version,
                processing_pipeline=pipeline_name,
                conversion_status=ConversionStatus.FAIL,
                conversion_errors=[f"YAML parse error: {str(e)}"],
            )

        # Parse with pySigma
        from sigma.collection import SigmaCollection
        from sigma.backends.splunk import SplunkBackend
        from sigma.exceptions import SigmaError

        try:
            collection = SigmaCollection.from_yaml(yaml_content)
        except Exception as e:
            return BackendTranslationResult(
                rule_id=rule_id,
                rule_hash=rule_hash,
                source_sigma_path=source_path,
                backend_name=self.BACKEND_NAME,
                backend_package=self.BACKEND_PACKAGE,
                backend_version=self._backend_version,
                processing_pipeline=pipeline_name,
                conversion_status=ConversionStatus.FAIL,
                conversion_errors=[f"pySigma rule parsing error: {str(e)}"],
            )

        # Resolve pipeline
        try:
            pipeline = self._resolve_pipeline(pipeline_name)
        except Exception as e:
            return BackendTranslationResult(
                rule_id=rule_id,
                rule_hash=rule_hash,
                source_sigma_path=source_path,
                backend_name=self.BACKEND_NAME,
                backend_package=self.BACKEND_PACKAGE,
                backend_version=self._backend_version,
                processing_pipeline=pipeline_name,
                conversion_status=ConversionStatus.UNSUPPORTED,
                conversion_errors=[f"Pipeline resolution error: {str(e)}"],
            )

        # Execute conversion
        try:
            backend = SplunkBackend(processing_pipeline=pipeline)
            queries = backend.convert(collection)

            if not queries or not any(q.strip() for q in queries):
                return BackendTranslationResult(
                    rule_id=rule_id,
                    rule_hash=rule_hash,
                    source_sigma_path=source_path,
                    backend_name=self.BACKEND_NAME,
                    backend_package=self.BACKEND_PACKAGE,
                    backend_version=self._backend_version,
                    processing_pipeline=pipeline_name,
                    conversion_status=ConversionStatus.FAIL,
                    conversion_errors=["Backend converted successfully but produced an empty query string."],
                )

            # Standard output is the first query for single-rule collections
            primary_query = queries[0].strip()
            query_sha256 = hashlib.sha256(primary_query.encode("utf-8")).hexdigest()

            # Audit semantic mappings
            semantic_mappings = self._audit_semantic_predicates(rule_data, primary_query, pipeline_name)

            return BackendTranslationResult(
                rule_id=rule_id,
                rule_hash=rule_hash,
                source_sigma_path=source_path,
                backend_name=self.BACKEND_NAME,
                backend_package=self.BACKEND_PACKAGE,
                backend_version=self._backend_version,
                processing_pipeline=pipeline_name,
                conversion_status=ConversionStatus.PASS,
                generated_query=primary_query,
                generated_query_sha256=query_sha256,
                conversion_errors=[],
                conversion_warnings=[],
                semantic_predicate_mappings=semantic_mappings,
            )

        except SigmaError as e:
            return BackendTranslationResult(
                rule_id=rule_id,
                rule_hash=rule_hash,
                source_sigma_path=source_path,
                backend_name=self.BACKEND_NAME,
                backend_package=self.BACKEND_PACKAGE,
                backend_version=self._backend_version,
                processing_pipeline=pipeline_name,
                conversion_status=ConversionStatus.UNSUPPORTED,
                conversion_errors=[f"pySigma conversion error (unsupported feature): {str(e)}"],
            )
        except Exception as e:
            return BackendTranslationResult(
                rule_id=rule_id,
                rule_hash=rule_hash,
                source_sigma_path=source_path,
                backend_name=self.BACKEND_NAME,
                backend_package=self.BACKEND_PACKAGE,
                backend_version=self._backend_version,
                processing_pipeline=pipeline_name,
                conversion_status=ConversionStatus.FAIL,
                conversion_errors=[f"Backend unexpected conversion exception: {str(e)}"],
            )

    def _audit_semantic_predicates(
        self, rule_data: Dict[str, Any], query: str, pipeline_name: Optional[str]
    ) -> List[SemanticPredicateMapping]:
        """Audit that each Sigma selection predicate is defensibly present in generated query."""
        mappings: List[SemanticPredicateMapping] = []
        detection_block = rule_data.get("detection", {})

        for sel_name, sel_val in detection_block.items():
            if sel_name == "condition" or not isinstance(sel_val, dict):
                continue

            for field_expr, expected_val in sel_val.items():
                parts = field_expr.split("|", 1)
                field_name = parts[0].strip()
                modifier = parts[1].strip() if len(parts) > 1 else None

                # Trace corresponding query fragment
                traced_frag, is_proven, notes = self._trace_predicate_in_query(
                    field_name, modifier, expected_val, query, pipeline_name
                )

                mappings.append(
                    SemanticPredicateMapping(
                        selection_id=sel_name,
                        source_field=field_name,
                        modifier=modifier,
                        source_value=expected_val,
                        target_query_fragment=traced_frag,
                        status=PredicateMappingStatus.PROVEN if is_proven else PredicateMappingStatus.NOT_PROVEN,
                        notes=notes,
                    )
                )

        return mappings

    def _trace_predicate_in_query(
        self, field_name: str, modifier: Optional[str], expected_val: Any, query: str, pipeline: Optional[str]
    ) -> Tuple[Optional[str], bool, str]:
        """Verify whether a predicate is reflected in the generated query."""
        str_val = str(expected_val)

        # Standard Splunk patterns
        if modifier == "endswith":
            candidate = f'{field_name}="*{str_val}"'
            if candidate in query:
                return candidate, True, "Exact suffix wildcard match in SPL"
        elif modifier == "contains":
            candidate = f'{field_name}="*{str_val}*"'
            if candidate in query:
                return candidate, True, "Exact containment wildcard match in SPL"
        elif modifier == "startswith":
            candidate = f'{field_name}="{str_val}*"'
            if candidate in query:
                return candidate, True, "Exact prefix wildcard match in SPL"
        else:
            # Exact match (quoted or unquoted number)
            candidate_quoted = f'{field_name}="{str_val}"'
            candidate_unquoted = f'{field_name}={str_val}'
            if candidate_quoted in query:
                return candidate_quoted, True, "Exact value match in SPL (quoted)"
            if candidate_unquoted in query:
                return candidate_unquoted, True, "Exact value match in SPL (numeric/unquoted)"

        # Check if CIM pipeline transformed field name
        if pipeline and "cim" in pipeline:
            cim_name = "Processes.process" if "Command" in field_name else "Processes.process_path"
            if modifier == "contains" and f'{cim_name}="*{str_val}*"' in query:
                return f'{cim_name}="*{str_val}*"', True, "CIM transformed field match"
            if modifier == "endswith" and f'{cim_name}="*{str_val}"' in query:
                return f'{cim_name}="*{str_val}"', True, "CIM transformed field match"

        # If value appears associated with field
        if field_name in query and str_val in query:
            return None, True, f"Field '{field_name}' and value '{str_val}' present in query with backend escaping"

        return None, False, f"Predicate for field '{field_name}' not traceable in query"

    def translate_cli(
        self,
        rule_path: Union[str, Path],
        pipeline_name: Optional[str] = "sysmon",
    ) -> Dict[str, Any]:
        """Perform an independent CLI translation check using sigma.exe CLI.

        Args:
            rule_path: Path to the Sigma rule file on disk.
            pipeline_name: Processing pipeline name (e.g. 'sysmon').

        Returns:
            Dict containing command, exit_code, stdout, stderr, and success bool.
        """
        sigma_exe = self.find_sigma_executable()
        if sigma_exe is None:
            return {
                "command": "sigma convert -t splunk ...",
                "exit_code": -1,
                "success": False,
                "error": "sigma CLI executable not found relative to active Python interpreter or PATH",
                "sigma_cli_version": self._get_package_version("sigma-cli"),
                "backend_package_version": self._backend_version,
            }

        rule_path_str = str(Path(rule_path).resolve())
        cmd = [
            str(sigma_exe),
            "convert",
            "-t",
            "splunk",
        ]
        if pipeline_name:
            cmd.extend(["-p", pipeline_name])
        else:
            cmd.append("--without-pipeline")

        cmd.append(rule_path_str)

        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=30,
            )
            # Find the query in stdout (skip 'Parsing Sigma rules')
            lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip() and "Parsing Sigma rules" not in ln]
            query_output = "\n".join(lines).strip()

            return {
                "command": " ".join(cmd),
                "exit_code": res.returncode,
                "success": res.returncode == 0 and bool(query_output),
                "query": query_output if res.returncode == 0 else None,
                "stdout": res.stdout,
                "stderr": res.stderr,
                "sigma_cli_version": self._get_package_version("sigma-cli"),
                "backend_package_version": self._backend_version,
            }
        except Exception as e:
            return {
                "command": " ".join(cmd),
                "exit_code": -1,
                "success": False,
                "error": str(e),
                "sigma_cli_version": self._get_package_version("sigma-cli"),
                "backend_package_version": self._backend_version,
            }

