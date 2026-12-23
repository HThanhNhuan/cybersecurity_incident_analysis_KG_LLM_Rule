from backend.rule_execution.app44d_mde_mapping import (
    map_mde_process_event,
)


def test_complete_mapping():
    result = map_mde_process_event({
        "FileName": "powershell.exe",
        "FolderPath": "C:\\Windows\\powershell.exe",
        "ProcessCommandLine": "powershell.exe -enc TEST",
    })

    assert result.mapping_status == "COMPLETE"
    assert result.normalized_fields["Image"].endswith(
        "powershell.exe"
    )
    assert result.normalized_fields["CommandLine"] == (
        "powershell.exe -enc TEST"
    )


def test_missing_commandline():
    result = map_mde_process_event({
        "FileName": "powershell.exe",
        "FolderPath": "C:\\Windows\\powershell.exe",
        "ProcessCommandLine": None,
    })

    assert result.mapping_status == "PARTIAL"
    assert result.missing_fields == ("CommandLine",)


def test_filename_path_mismatch():
    result = map_mde_process_event({
        "FileName": "powershell.exe",
        "FolderPath": "C:\\Windows\\cmd.exe",
        "ProcessCommandLine": "test",
    })

    assert "Image" not in result.normalized_fields
    assert "Image" in result.missing_fields


def test_no_commandline_fabrication():
    result = map_mde_process_event({
        "FileName": "cmd.exe",
        "FolderPath": "C:\\Windows\\cmd.exe",
    })

    assert "CommandLine" not in result.normalized_fields


def test_case_insensitive_filename():
    result = map_mde_process_event({
        "FileName": "POWERSHELL.EXE",
        "FolderPath": "C:\\Windows\\powershell.exe",
        "ProcessCommandLine": "test",
    })

    assert result.mapping_status == "COMPLETE"


def test_missing_all_fields():
    result = map_mde_process_event({})

    assert result.mapping_status == "PARTIAL"
    assert set(result.missing_fields) == {
        "Image", "CommandLine"
    }


def test_provenance():
    result = map_mde_process_event({
        "FileName": "schtasks.exe",
        "FolderPath": "C:\\Windows\\schtasks.exe",
        "ProcessCommandLine": "schtasks.exe /create",
    })

    assert result.provenance["Image"] == (
        "DeviceProcessEvents.FolderPath"
    )
    assert result.provenance["CommandLine"] == (
        "DeviceProcessEvents.ProcessCommandLine"
    )
