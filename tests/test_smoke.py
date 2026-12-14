from riskrated.cli import EXIT_CONFIG_ERROR, EXIT_OK, main


def test_help_exits_ok() -> None:
    assert main(["--help"]) == EXIT_OK


def test_unknown_command_is_a_config_error_not_a_gate_failure() -> None:
    assert main(["nope"]) == EXIT_CONFIG_ERROR
