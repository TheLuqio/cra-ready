from craready import __version__, config


def test_package_imports_and_has_version() -> None:
    assert __version__ == "0.1.0"


def test_config_uses_cyclonedx_1_5() -> None:
    assert config.CYCLONEDX_SPEC_VERSION == "1.5"
