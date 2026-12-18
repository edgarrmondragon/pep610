"""Test the PEP 610 parser."""

from __future__ import annotations

import json
import typing as t
from importlib.metadata import Distribution

import pytest

import pep610

if t.TYPE_CHECKING:
    from pathlib import Path

    from pep610._types import DirectUrlDict


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        pytest.param(
            {"url": "file:///home/user/project", "dir_info": {"editable": True}},
            pep610.DirectUrl(
                url="file:///home/user/project",
                info=pep610.DirInfo(editable=True),
            ),
            id="local_editable",
        ),
        pytest.param(
            {"url": "file:///home/user/project", "dir_info": {"editable": False}},
            pep610.DirectUrl(
                url="file:///home/user/project",
                info=pep610.DirInfo(editable=False),
            ),
            id="local_not_editable",
        ),
        pytest.param(
            {"url": "file:///home/user/project", "dir_info": {}},
            pep610.DirectUrl(
                url="file:///home/user/project",
                info=pep610.DirInfo(editable=None),
            ),
            id="local_no_editable_info",
        ),
        pytest.param(
            {
                "url": "https://github.com/pypa/pip/archive/1.3.1.zip",
                "archive_info": {
                    "hashes": {
                        "md5": "c4e0f0a1e0a5e708c8e3e3c4cbe2e85f",
                        "sha256": "2dc6b5a470a1bde68946f263f1af1515a2574a150a30d6ce02c6ff742fcc0db8",  # ruff:ignore[line-too-long]
                    }
                },
            },
            pep610.DirectUrl(
                url="https://github.com/pypa/pip/archive/1.3.1.zip",
                info=pep610.ArchiveInfo(
                    hashes={
                        "md5": "c4e0f0a1e0a5e708c8e3e3c4cbe2e85f",
                        "sha256": "2dc6b5a470a1bde68946f263f1af1515a2574a150a30d6ce02c6ff742fcc0db8",  # ruff:ignore[line-too-long]
                    },
                ),
            ),
            id="archive_hashes",
        ),
        pytest.param(
            {
                "url": "https://github.com/pypa/pip/archive/1.3.1.zip",
                "archive_info": {
                    "hash": "sha256=2dc6b5a470a1bde68946f263f1af1515a2574a150a30d6ce02c6ff742fcc0db8",  # ruff:ignore[line-too-long]
                },
            },
            pep610.DirectUrl(
                url="https://github.com/pypa/pip/archive/1.3.1.zip",
                info=pep610.ArchiveInfo(
                    hash=pep610.HashData(
                        "sha256",
                        "2dc6b5a470a1bde68946f263f1af1515a2574a150a30d6ce02c6ff742fcc0db8",
                    ),
                ),
            ),
            id="archive_sha256_legacy",
        ),
        pytest.param(
            {
                "url": "file://path/to/my.whl",
                "archive_info": {},
            },
            pep610.DirectUrl(
                url="file://path/to/my.whl",
                info=pep610.ArchiveInfo(hash=None),
            ),
            id="archive_no_hashes",
        ),
        pytest.param(
            {
                "url": "https://github.com/pypa/pip.git",
                "vcs_info": {
                    "vcs": "git",
                    "requested_revision": "1.3.1",
                    "resolved_revision_type": "tag",
                    "commit_id": "7921be1537eac1e97bc40179a57f0349c2aee67d",
                },
            },
            pep610.DirectUrl(
                url="https://github.com/pypa/pip.git",
                info=pep610.VCSInfo(
                    vcs="git",
                    requested_revision="1.3.1",
                    resolved_revision_type="tag",
                    commit_id="7921be1537eac1e97bc40179a57f0349c2aee67d",
                ),
            ),
            id="vcs_git",
        ),
        pytest.param(
            {
                "url": "https://github.com/pypa/pip.git",
                "vcs_info": {
                    "vcs": "git",
                    "resolved_revision_type": "tag",
                    "commit_id": "7921be1537eac1e97bc40179a57f0349c2aee67d",
                },
            },
            pep610.DirectUrl(
                url="https://github.com/pypa/pip.git",
                info=pep610.VCSInfo(
                    vcs="git",
                    requested_revision=None,
                    resolved_revision_type="tag",
                    commit_id="7921be1537eac1e97bc40179a57f0349c2aee67d",
                ),
            ),
            id="vcs_git_no_requested_revision",
        ),
        pytest.param(
            {
                "url": "https://github.com/pypa/pip.git",
                "vcs_info": {
                    "vcs": "git",
                    "requested_revision": "1.3.1",
                    "resolved_revision": "1.3.1",
                    "resolved_revision_type": "tag",
                    "commit_id": "7921be1537eac1e97bc40179a57f0349c2aee67d",
                },
            },
            pep610.DirectUrl(
                url="https://github.com/pypa/pip.git",
                info=pep610.VCSInfo(
                    vcs="git",
                    requested_revision="1.3.1",
                    resolved_revision="1.3.1",
                    resolved_revision_type="tag",
                    commit_id="7921be1537eac1e97bc40179a57f0349c2aee67d",
                ),
            ),
            id="vcs_git_resolved_revision",
        ),
        pytest.param(
            {
                "url": "https://github.com/pypa/pip.git",
                "vcs_info": {
                    "vcs": "git",
                    "requested_revision": "1.3.1",
                    "resolved_revision": "1.3.1",
                    "commit_id": "7921be1537eac1e97bc40179a57f0349c2aee67d",
                },
            },
            pep610.DirectUrl(
                url="https://github.com/pypa/pip.git",
                info=pep610.VCSInfo(
                    vcs="git",
                    requested_revision="1.3.1",
                    resolved_revision="1.3.1",
                    resolved_revision_type=None,
                    commit_id="7921be1537eac1e97bc40179a57f0349c2aee67d",
                ),
            ),
            id="vcs_no_resolved_revision",
        ),
    ],
)
def test_parse(data: DirectUrlDict, expected: object, tmp_path: Path) -> None:
    """Test the parse function."""
    dist = Distribution.at(tmp_path)
    _ = pep610.write_to_distribution(dist, data)

    result = pep610.read_from_distribution(dist)
    assert result == expected
    assert result is not None

    assert pep610.to_dict(result) == data


def test_to_json() -> None:
    """Test the to_json method."""
    data = pep610.DirectUrl(
        url="file:///home/user/project",
        info=pep610.DirInfo(editable=True),
    )

    assert data.to_json() == '{"dir_info": {"editable": true}, "url": "file:///home/user/project"}'


def test_local_directory(tmp_path: Path) -> None:
    """Test that a local directory is read back as a local directory."""
    data: DirectUrlDict = {
        "url": "file:///home/user/project",
        "dir_info": {"editable": True},
    }
    dist = Distribution.at(tmp_path)
    _ = pep610.write_to_distribution(dist, data)

    result = pep610.read_from_distribution(dist)
    assert isinstance(result, pep610.DirectUrl)
    assert result.url == "file:///home/user/project"
    assert isinstance(result.info, pep610.DirInfo)
    assert result.info.is_editable()
    assert pep610.to_dict(result) == data

    result.info.editable = False
    assert pep610.to_dict(result) == {
        "url": "file:///home/user/project",
        "dir_info": {"editable": False},
    }

    result.info.editable = None
    assert pep610.to_dict(result) == {
        "url": "file:///home/user/project",
        "dir_info": {},
    }


def test_archive_hashes_merged(tmp_path: Path) -> None:
    """Test that archive hashes are merged."""
    data: DirectUrlDict = {
        "url": "file://path/to/my.whl",
        "archive_info": {
            "hash": "sha256=2dc6b5a470a1bde68946f263f1af1515a2574a150a30d6ce02c6ff742fcc0db8",
            "hashes": {
                "md5": "c4e0f0a1e0a5e708c8e3e3c4cbe2e85f",
                "sha256": "1dc6b5a470a1bde68946f263f1af1515a2574a150a30d6ce02c6ff742fcc0db9",
            },
        },
    }
    dist = Distribution.at(tmp_path)
    _ = pep610.write_to_distribution(dist, data)

    result = pep610.read_from_distribution(dist)
    assert isinstance(result, pep610.DirectUrl)
    assert result.url == "file://path/to/my.whl"
    assert isinstance(result.info, pep610.ArchiveInfo)
    assert result.info.hash == pep610.HashData(
        "sha256",
        "2dc6b5a470a1bde68946f263f1af1515a2574a150a30d6ce02c6ff742fcc0db8",
    )
    assert result.info.hashes == {
        "md5": "c4e0f0a1e0a5e708c8e3e3c4cbe2e85f",
        "sha256": "1dc6b5a470a1bde68946f263f1af1515a2574a150a30d6ce02c6ff742fcc0db9",
    }
    assert result.info.all_hashes == {
        "md5": "c4e0f0a1e0a5e708c8e3e3c4cbe2e85f",
        "sha256": "1dc6b5a470a1bde68946f263f1af1515a2574a150a30d6ce02c6ff742fcc0db9",
    }


def test_archive_no_hashes(tmp_path: Path) -> None:
    """Test an archive with no hashes."""
    data: DirectUrlDict = {
        "url": "file://path/to/my.whl",
        "archive_info": {},
    }
    dist = Distribution.at(tmp_path)
    _ = pep610.write_to_distribution(dist, data)

    result = pep610.read_from_distribution(dist)
    assert isinstance(result, pep610.DirectUrl)
    assert result.url == "file://path/to/my.whl"
    assert isinstance(result.info, pep610.ArchiveInfo)
    assert result.info.hash is None
    assert result.info.hashes is None
    assert result.info.all_hashes == {}


def test_archive_no_valid_algorithms(tmp_path: Path) -> None:
    """Test an archive without any of the required algorithms."""
    data: DirectUrlDict = {
        "url": "file://path/to/my.whl",
        "archive_info": {
            "hashes": {
                "notavalidalgo": "1234",
            },
        },
    }
    dist = Distribution.at(tmp_path)
    _ = pep610.write_to_distribution(dist, data)

    result = pep610.read_from_distribution(dist)
    assert isinstance(result, pep610.DirectUrl)
    assert result.url == "file://path/to/my.whl"
    assert isinstance(result.info, pep610.ArchiveInfo)
    assert result.info.hash is None
    assert result.info.hashes == {"notavalidalgo": "1234"}
    assert result.info.all_hashes == {"notavalidalgo": "1234"}
    assert not result.info.has_valid_algorithms()


def test_unknown_url_type(tmp_path: Path) -> None:
    """Test that an unknown URL type is read back as None."""
    data: DirectUrlDict = {  # mypy: ignore[typeddict-unknown-key]
        "url": "unknown:///home/user/project",
        "unknown_info": {},  # pyrefly: ignore[bad-typed-dict-key]  # ty:ignore[unknown-typed-dict-constructor-key]
    }
    dist = Distribution.at(tmp_path)
    _ = pep610.write_to_distribution(dist, data)

    with pytest.raises(pep610.DirectUrlValidationError, match="exactly one"):
        _ = pep610.read_from_distribution(dist)


@pytest.mark.parametrize(
    ("data", "match"),
    [
        pytest.param({"dir_info": {}}, "'url'", id="missing_url"),
        pytest.param({"url": "file:///x"}, "exactly one", id="no_info"),
        pytest.param(
            {"url": "file:///x", "dir_info": {}, "archive_info": {}},
            "exactly one",
            id="multiple_info",
        ),
        pytest.param({"url": "file:///x", "vcs_info": []}, "must be an object", id="non_dict_info"),
        pytest.param(
            {"url": "https://x/a.zip", "archive_info": {"hash": "sha256"}},
            "<algorithm>=<digest>",
            id="malformed_hash",
        ),
        pytest.param(
            {"url": "https://x.git", "vcs_info": {"vcs": "git"}},
            "'vcs' and 'commit_id'",
            id="vcs_missing_commit_id",
        ),
        pytest.param(
            {"url": "https://x.git", "vcs_info": {"commit_id": "abc"}},
            "'vcs' and 'commit_id'",
            id="vcs_missing_vcs",
        ),
        pytest.param([], "JSON object", id="not_a_mapping"),
    ],
)
def test_parse_invalid(data: object, match: str) -> None:
    """Test that malformed data raises a validation error."""
    with pytest.raises(pep610.DirectUrlValidationError, match=match):
        _ = pep610.parse(data)  # mypy: ignore[arg-type]  # ty:ignore[invalid-argument-type]  # pyrefly: ignore[bad-argument-type]


def test_invalid_json(tmp_path: Path) -> None:
    """Test that invalid JSON raises a validation error."""
    _ = (tmp_path / "direct_url.json").write_text("{not json")
    with pytest.raises(pep610.DirectUrlValidationError, match="not valid JSON"):
        _ = pep610.read_from_distribution(Distribution.at(tmp_path))


def test_dir_info_default() -> None:
    """Test that ``editable`` is optional."""
    assert pep610.DirInfo().editable is None


@pytest.mark.parametrize(
    "info",
    [
        pep610.VCSInfo(vcs="git", commit_id="abc123", requested_revision="main"),
        pep610.ArchiveInfo(hashes={"sha256": "abc123"}),
        pep610.DirInfo(editable=True),
    ],
    ids=["vcs", "archive", "dir"],
)
def test_write_direct_url_object(
    tmp_path: Path,
    info: pep610.VCSInfo | pep610.ArchiveInfo | pep610.DirInfo,
) -> None:
    """Test writing a DirectUrl object, with a subdirectory, and reading it back."""
    direct_url = pep610.DirectUrl(url="https://example.com/x", info=info, subdirectory="app")
    dist = Distribution.at(tmp_path)
    _ = pep610.write_to_distribution(dist, direct_url)

    assert pep610.read_from_distribution(dist) == direct_url
    assert json.loads(direct_url.to_json()) == pep610.to_dict(direct_url)
    assert pep610.to_dict(direct_url)["subdirectory"] == "app"  # pyrefly: ignore[not-required-key-access]


def test_no_file(tmp_path: Path) -> None:
    """Test that a missing file is read back as None."""
    dist = Distribution.at(tmp_path)
    assert pep610.read_from_distribution(dist) is None


def _get_direct_url_packages(report: dict[str, t.Any]) -> dict[str, pep610.DirectUrl]:  # pyrefly: ignore[explicit-any]
    """Get direct URL packages from a pip install report."""
    return {
        # pyrefly: ignore[explicit-any-use]
        package["metadata"]["name"]: pep610.parse(package["download_info"])
        # pyrefly: ignore[explicit-any-use]
        for package in report["install"]
        if package["is_direct"]
    }


def test_parse_pip_install_report(pip_install_report: dict[str, t.Any]) -> None:  # pyrefly: ignore[explicit-any]
    """Test parsing a pip install report."""
    packages = _get_direct_url_packages(pip_install_report)

    assert packages == {
        "packaging": pep610.DirectUrl(
            url="https://github.com/pypa/packaging",
            info=pep610.VCSInfo(
                vcs="git",
                requested_revision="main",
                commit_id="4f42225e91a0be634625c09e84dd29ea82b85e27",
            ),
        ),
    }


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        pytest.param(
            {
                "url": "file:///home/user/project",
                "dir_info": {"editable": True},
            },
            True,
            id="editable",
        ),
        pytest.param(
            {
                "url": "file:///home/user/project",
                "dir_info": {"editable": False},
            },
            False,
            id="not_editable",
        ),
        pytest.param(
            {
                "url": "file:///home/user/project",
                "dir_info": {},
            },
            False,
            id="no_editable_info",
        ),
        pytest.param(
            {
                "url": "https://github.com/pypa/pip.git",
                "vcs_info": {
                    "vcs": "git",
                    "requested_revision": "1.3.1",
                    "resolved_revision_type": "tag",
                    "commit_id": "7921be1537eac1e97bc40179a57f0349c2aee67d",
                },
            },
            False,
            id="vcs_git",
        ),
    ],
)
def test_is_editable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    data: DirectUrlDict,
    expected: bool,  # ruff:ignore[boolean-annotated-positional-parameter]
) -> None:
    """Test the is_editable function."""

    def _get_dist(distribution_name: str) -> Distribution:  # ruff:ignore[unused-function-parameter]
        dist = Distribution.at(tmp_path)
        _ = pep610.write_to_distribution(dist, data)
        return dist

    monkeypatch.setattr("pep610._pep610.distribution", _get_dist)
    assert pep610.is_editable("my_package") is expected
