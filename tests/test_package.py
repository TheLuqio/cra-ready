from craready import __version__, config


def test_package_imports_and_has_version() -> None:
    assert __version__ == "0.1.0"


def test_config_uses_cyclonedx_1_5() -> None:
    assert config.CYCLONEDX_SPEC_VERSION == "1.5"


def test_severity_bands_are_ordered() -> None:
    assert (
        config.CVSS_CRITICAL_MIN
        > config.CVSS_HIGH_MIN
        > config.CVSS_MEDIUM_MIN
        > config.CVSS_LOW_MIN
    )


def test_cache_expiry_is_24_hours() -> None:
    assert config.CACHE_MAX_AGE_SECONDS == 24 * 60 * 60


def test_user_agent_identifies_only_the_tool() -> None:
    assert config.USER_AGENT == "craready/0.1.0"
