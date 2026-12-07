#!/usr/bin/env python3
"""AGY File Archivist — Windows-Native Stdio MCP Server (Zero Third-Party Dependencies).

Enforces zero physical deletion, kernel-level anti-overwrite (with Windows pure case-rename relay),
NTFS node-verified append-only protected paths, reparse-point containment, soft file-count gates,
and a one-way _agy_archive pool with real-time JSONL audit logging.
"""

from __future__ import annotations

import ctypes
from datetime import datetime
import fnmatch
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any
import uuid

SERVER_NAME: str = "archivist"
SERVER_TITLE: str = "AGY File Archivist MCP Server"
SERVER_VERSION: str = "0.2.0+1207"
SERVER_DESCRIPTION: str = (
    "Windows-native zero-deletion, anti-overwrite, one-way archive filesystem organizer "
    "with deterministic JSONL audit logging."
)
SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = (
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)

LARGE_FILE_BYTES: int = 104_857_600  # 100 MiB (100 * 1024 * 1024)
SINGLE_DIR_ENTRY_SOFT_LIMIT: int = 500
TOTAL_SCAN_FILE_SOFT_LIMIT: int = 2000

ARCHIVE_DIR_NAME: str = "_agy_archive"
AUDIT_LOG_FILENAME: str = "audit_log.jsonl"

DEFAULT_PROTECTED_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".svn",
        ".hg",
        ".agents",
        ".agent",
        "_agents",
        "_agent",
        ".gemini",
        ARCHIVE_DIR_NAME,
    }
)

DEEP_SKIP_SYSTEM_META_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".svn",
        ".hg",
        ".gemini",
        ARCHIVE_DIR_NAME,
    }
)

USER_SENSITIVE_SUBDIRS: frozenset[str] = frozenset(
    {
        "appdata",
        ".gemini",
        ".ssh",
        ".gnupg",
        ".aws",
        ".config",
    }
)

DRIVE_SYSTEM_DIRS: frozenset[str] = frozenset(
    {
        "windows",
        "program files",
        "program files (x86)",
        "programdata",
        "$recycle.bin",
        "system volume information",
        "recovery",
        "perflogs",
    }
)

if sys.platform == "win32":
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _MoveFileExW = _kernel32.MoveFileExW
    _MoveFileExW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
    _MoveFileExW.restype = ctypes.c_int
else:
    _MoveFileExW = None


class SafeFsError(Exception):
    """Structured security or validation rejection in AGY File Archivist."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


class _ScanSoftLimitExceeded(Exception):
    """Internal control-flow signal raised when scan/search crosses file-count soft thresholds."""

    def __init__(self, trigger_path: str, reason: str) -> None:
        super().__init__(reason)
        self.trigger_path = trigger_path
        self.reason = reason


def _require_windows_platform() -> None:
    if sys.platform != "win32" or _MoveFileExW is None:
        raise SafeFsError(
            "UnsupportedPlatformError",
            f"AGY File Archivist 仅支持 Windows 本地磁盘环境（当前平台: {sys.platform}）。",
        )


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _human_size(size_bytes: int) -> str:
    if size_bytes < 1024:
        return f"{size_bytes} B"
    units = ["KB", "MB", "GB", "TB"]
    val = float(size_bytes)
    for unit in units:
        val /= 1024.0
        if val < 1024.0 or unit == "TB":
            return f"{val:.1f} {unit}"
    return f"{size_bytes} B"


def _norm_parts(path: Path) -> tuple[str, ...]:
    return tuple(part.casefold() for part in path.parts)


def _is_same_or_subpath(target: Path, base: Path) -> bool:
    t_parts = _norm_parts(target)
    b_parts = _norm_parts(base)
    if len(t_parts) < len(b_parts):
        return False
    return t_parts[: len(b_parts)] == b_parts


def _is_same_path(a: Path, b: Path) -> bool:
    return _norm_parts(a) == _norm_parts(b)


def _lstat_or_none(path: Path) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except (FileNotFoundError, NotADirectoryError, OSError):
        return None


def _is_reparse_stat(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    return bool(file_attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400))


def _strip_extended_win_prefix(raw: str) -> str:
    if raw.startswith("\\\\?\\") and not raw.startswith("\\\\?\\UNC\\"):
        return raw[4:]
    return raw


def _canonicalize_existing_prefix(root: Path, lex_path: Path) -> Path:
    """Expands Windows 8.3 short names and trailing dots on existing non-reparse components below root."""
    if _is_same_path(lex_path, root):
        return root
    rel_parts = lex_path.parts[len(root.parts) :]
    cur = root
    last_existing = root
    existing_end = 0
    for idx, seg in enumerate(rel_parts):
        nxt = cur / seg
        st = _lstat_or_none(nxt)
        if st is None or _is_reparse_stat(st):
            break
        cur = nxt
        last_existing = nxt
        existing_end = idx + 1

    if existing_end == 0:
        return lex_path

    try:
        real_str = _strip_extended_win_prefix(os.path.realpath(str(last_existing)))
        real_existing = Path(real_str)
    except OSError:
        real_existing = last_existing

    remaining = rel_parts[existing_end:]
    return real_existing.joinpath(*remaining) if remaining else real_existing


def _win_move_atomic_no_overwrite(src: Path, dst: Path) -> None:
    """Win32 kernel-level same-volume move/rename with zero overwrite and zero copy-delete fallback."""
    _require_windows_platform()
    assert _MoveFileExW is not None
    # dwFlags = 0 strictly disables MOVEFILE_REPLACE_EXISTING (0x1) and MOVEFILE_COPY_ALLOWED (0x2)
    ok = _MoveFileExW(str(src), str(dst), 0)
    if not ok:
        err = ctypes.get_last_error()
        if err in (80, 183):  # ERROR_FILE_EXISTS, ERROR_ALREADY_EXISTS
            raise SafeFsError(
                "TargetAlreadyExistsError",
                f"目标已存在，OS 内核拒绝覆盖 (WinError {err}): {dst}",
            )
        if err in (32, 33):  # ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION
            raise OSError(err, f"文件被其他进程占用锁定 (WinError {err}): {ctypes.FormatError(err)}", str(src))
        if err == 17:  # ERROR_NOT_SAME_DEVICE
            raise SafeFsError("CrossDriveForbiddenError", f"严禁跨卷/跨盘移动 (WinError 17): {src} -> {dst}")
        raise OSError(err, f"MoveFileExW 失败 (WinError {err}): {ctypes.FormatError(err)}", str(src))


def _json_text(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, indent=2)


class SafeFsEngine:
    """Stateful session engine enforcing all 7 AGY File Archivist security invariants."""

    def __init__(self) -> None:
        self.active_root: Path | None = None
        self.archive_root: Path | None = None
        self.batch_id: str | None = None
        self.batch_dir: Path | None = None
        self.audit_log_path: Path | None = None
        self._protected_rel_paths: list[str] = []  # Append-only normalized POSIX relative paths
        self._protected_abs_paths: list[Path] = []
        self.op_counts: dict[str, int] = {
            "create_directory": 0,
            "copy_item": 0,
            "move_or_rename": 0,
            "archive_item": 0,
            "blocked_or_error": 0,
        }

    def _require_locked(self) -> Path:
        _require_windows_platform()
        if self.active_root is None or self.archive_root is None or self.batch_dir is None:
            raise SafeFsError(
                "WorkspaceNotLockedError",
                "工作区尚未锁根。请先调用 lock_workspace 完成根目录锁定与保护区登记。",
            )
        return self.active_root

    def _to_rel_posix(self, path: Path) -> str:
        root = self._require_locked()
        if _is_same_path(path, root):
            return "."
        rel_parts = path.parts[len(root.parts) :]
        return "/".join(rel_parts)

    def _init_batch_storage(self, resolved_root: Path, batch_label: str = "") -> None:
        """Initializes _agy_archive/<batch>/audit_log.jsonl safely."""
        archive_root = resolved_root / ARCHIVE_DIR_NAME
        ar_st = _lstat_or_none(archive_root)
        if ar_st is not None:
            if _is_reparse_stat(ar_st):
                raise SafeFsError(
                    "ReparsePointForbiddenError",
                    f"归档目录 {archive_root} 是符号链接或 Junction，拒绝操作。",
                )
            if not stat.S_ISDIR(ar_st.st_mode):
                raise SafeFsError(
                    "TargetAlreadyExistsError",
                    f"工作区下存在同名非目录文件 {ARCHIVE_DIR_NAME}，无法初始化归档池。",
                )
        else:
            os.mkdir(archive_root)

        ts_base = datetime.now().strftime("%Y%m%d_%H%M%S")
        clean_label = re.sub(r"[^A-Za-z0-9_\-\u4e00-\u9fff]+", "_", (batch_label or "").strip()).strip("_")
        if clean_label:
            clean_label = clean_label[:32]
            candidate_batch = f"{ts_base}_{clean_label}"
        else:
            candidate_batch = ts_base

        batch_dir = archive_root / candidate_batch
        suffix_idx = 1
        while _lstat_or_none(batch_dir) is not None:
            batch_dir = archive_root / f"{candidate_batch}_{suffix_idx:02d}"
            suffix_idx += 1

        os.mkdir(batch_dir)
        audit_log_path = batch_dir / AUDIT_LOG_FILENAME
        with open(audit_log_path, "x", encoding="utf-8", newline="\n") as fh:
            fh.flush()

        self.archive_root = archive_root
        self.batch_id = batch_dir.name
        self.batch_dir = batch_dir
        self.audit_log_path = audit_log_path

    def _ensure_active_batch_ready(self) -> None:
        """Self-heals batch storage if user manually deleted _agy_archive mid-session."""
        root = self._require_locked()
        assert self.archive_root is not None and self.batch_dir is not None and self.audit_log_path is not None

        ar_st = _lstat_or_none(self.archive_root)
        batch_st = _lstat_or_none(self.batch_dir)
        log_st = _lstat_or_none(self.audit_log_path)
        if ar_st is not None and batch_st is not None and log_st is not None:
            if _is_reparse_stat(ar_st) or _is_reparse_stat(batch_st) or _is_reparse_stat(log_st):
                raise SafeFsError("ReparsePointForbiddenError", "归档目录或审计日志被替换为符号链接，拒绝写入。")
            return

        # User manually deleted _agy_archive or current batch folder after previous round: create fresh batch
        self._init_batch_storage(root, batch_label="")

    def _validate_not_high_risk_root(self, raw_root: str) -> Path:
        _require_windows_platform()
        if not isinstance(raw_root, str) or not raw_root.strip() or "\x00" in raw_root:
            raise SafeFsError("InvalidRootPathError", "root_path 不能为空或包含非法空字节。")

        cleaned = os.path.expanduser(raw_root.strip())
        if cleaned.startswith("\\\\") or cleaned.startswith("//"):
            raise SafeFsError("InvalidRootPathError", f"不支持将网络 UNC 路径设为工作区根: {raw_root}")

        lex_path = Path(os.path.abspath(cleaned))
        if not lex_path.drive or len(lex_path.drive) != 2 or not lex_path.drive[0].isalpha():
            raise SafeFsError("InvalidRootPathError", f"工作区根必须包含合法的 Windows 本地盘符: {raw_root}")

        for seg in lex_path.parts[1:]:
            if ":" in seg:
                raise SafeFsError("InvalidRootPathError", f"根路径包含非法冒号或 NTFS 数据流语法: {raw_root}")

        parts_cf = _norm_parts(lex_path)
        if len(parts_cf) < 2:
            raise SafeFsError(
                "HighRiskRootForbiddenError",
                f"严禁将盘符根目录本身设为工作区根（至少需要 1 层子目录）: {lex_path}",
            )

        # Check high-risk system directories BEFORE touching filesystem handles
        self._check_blacklist_parts(lex_path)

        st = _lstat_or_none(lex_path)
        if st is None:
            raise SafeFsError("RootNotFoundError", f"指定的根目录不存在: {lex_path}")
        if _is_reparse_stat(st):
            raise SafeFsError(
                "ReparsePointForbiddenError",
                f"指定的根目录是符号链接或 Windows Junction，拒绝锁根: {lex_path}",
            )
        if not stat.S_ISDIR(st.st_mode):
            raise SafeFsError("NotADirectoryError", f"指定的根路径不是目录: {lex_path}")

        # Walk ancestors from drive root to lex_path to ensure no intermediate Junctions/Symlinks
        cur = Path(lex_path.anchor)
        for seg in lex_path.parts[1:]:
            cur = cur / seg
            cur_st = _lstat_or_none(cur)
            if cur_st is not None and _is_reparse_stat(cur_st):
                raise SafeFsError(
                    "ReparsePointForbiddenError",
                    f"根路径祖先节点包含符号链接或 Junction ({cur})，拒绝锁根。",
                )

        resolved = Path(_strip_extended_win_prefix(str(lex_path.resolve(strict=True))))
        if resolved.drive.casefold() != lex_path.drive.casefold():
            raise SafeFsError("CrossDriveForbiddenError", f"根路径解析后发生跨盘偏移，拒绝锁根: {resolved}")
        if len(_norm_parts(resolved)) < 2:
            raise SafeFsError("HighRiskRootForbiddenError", f"严禁将盘符根目录设为工作区根: {resolved}")

        self._check_blacklist_parts(resolved)
        return resolved

    def _check_blacklist_parts(self, candidate: Path) -> None:
        parts = _norm_parts(candidate)
        if len(parts) < 2:
            raise SafeFsError("HighRiskRootForbiddenError", f"严禁锁定盘符根目录: {candidate}")

        top_dir = parts[1]
        if top_dir in DRIVE_SYSTEM_DIRS:
            raise SafeFsError(
                "HighRiskRootForbiddenError",
                f"命中永久系统高危目录黑名单，严禁锁根: {candidate}",
            )

        for env_key in ("SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
            env_val = os.environ.get(env_key)
            if env_val:
                env_path = Path(os.path.abspath(env_val))
                if _is_same_or_subpath(candidate, env_path):
                    raise SafeFsError(
                        "HighRiskRootForbiddenError",
                        f"命中系统目录 ({env_key}={env_path}) 黑名单，严禁锁根: {candidate}",
                    )

        if top_dir == "users":
            if len(parts) == 2:
                raise SafeFsError("HighRiskRootForbiddenError", f"严禁锁定 Users 总目录: {candidate}")
            if len(parts) == 3:
                raise SafeFsError("HighRiskRootForbiddenError", f"严禁直接锁定用户主目录根本身: {candidate}")
            if len(parts) >= 4 and parts[3] in USER_SENSITIVE_SUBDIRS:
                raise SafeFsError(
                    "HighRiskRootForbiddenError",
                    f"命中用户敏感配置/数据目录黑名单 ({parts[3]})，严禁锁根: {candidate}",
                )

        try:
            home_dir = Path(os.path.abspath(str(Path.home())))
            if _is_same_path(candidate, home_dir):
                raise SafeFsError("HighRiskRootForbiddenError", f"严禁直接锁定当前用户主目录根: {candidate}")
            for sub in USER_SENSITIVE_SUBDIRS:
                if _is_same_or_subpath(candidate, home_dir / sub):
                    raise SafeFsError(
                        "HighRiskRootForbiddenError",
                        f"命中用户敏感目录黑名单 (~/{sub})，严禁锁根: {candidate}",
                    )
        except SafeFsError:
            raise
        except Exception:
            pass

    def _resolve_in_workspace(
        self,
        raw_path: str,
        *,
        allow_root: bool = True,
        allow_leaf_reparse: bool = False,
    ) -> Path:
        root = self._require_locked()
        if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path:
            raise SafeFsError("InvalidPathError", "路径参数不能为空或包含空字节。")

        raw_clean = raw_path.strip()
        if raw_clean.startswith("\\\\") or raw_clean.startswith("//"):
            raise SafeFsError("CrossDriveForbiddenError", f"严禁访问 UNC 网络路径: {raw_path}")

        expanded = Path(os.path.expanduser(raw_clean))
        if expanded.drive:
            if expanded.drive.casefold() != root.drive.casefold():
                raise SafeFsError(
                    "CrossDriveForbiddenError",
                    f"严禁跨盘操作: 工作区位于 {root.drive}，请求路径位于 {expanded.drive} ({raw_path})",
                )
            combined = expanded
        elif raw_clean.startswith(("/", "\\")):
            combined = Path(root.anchor) / raw_clean.lstrip("/\\")
        else:
            combined = root / expanded

        lex_resolved = Path(os.path.abspath(str(combined)))
        if lex_resolved.drive.casefold() != root.drive.casefold():
            raise SafeFsError(
                "CrossDriveForbiddenError",
                f"路径解析后跨盘 ({lex_resolved.drive} != {root.drive}): {raw_path}",
            )

        if not _is_same_or_subpath(lex_resolved, root):
            raise SafeFsError(
                "PathTraversalError",
                f"路径越出当前锁定工作区边界 ({root}): {raw_path} -> {lex_resolved}",
            )

        if not allow_root and _is_same_path(lex_resolved, root):
            raise SafeFsError("RootOperationForbiddenError", "不允许对工作区根目录本身执行此变更操作。")

        rel_segments = lex_resolved.parts[len(root.parts) :]
        cur = root
        for idx, seg in enumerate(rel_segments):
            if ":" in seg:
                raise SafeFsError(
                    "InvalidPathError",
                    f"严禁使用 NTFS 备用数据流 (ADS) 或非法冒号路径段: {raw_path}",
                )
            cur = cur / seg
            is_leaf = idx == len(rel_segments) - 1
            cur_st = _lstat_or_none(cur)
            if cur_st is not None and _is_reparse_stat(cur_st):
                if not (is_leaf and allow_leaf_reparse):
                    raise SafeFsError(
                        "ReparsePointForbiddenError",
                        f"检测到符号链接或 Windows Reparse Point ({self._to_rel_posix(cur)})，严禁穿透访问或修改。",
                    )

        return lex_resolved

    def _is_in_archive(self, path: Path) -> bool:
        root = self._require_locked()
        assert self.archive_root is not None
        canon = _canonicalize_existing_prefix(root, path)
        return _is_same_or_subpath(canon, self.archive_root) or _is_same_or_subpath(path, self.archive_root)

    def _is_audit_protected_target(self, path: Path) -> bool:
        """True if path is _agy_archive root, any audit_log.jsonl, or an ancestor of an existing audit_log.jsonl."""
        root = self._require_locked()
        assert self.archive_root is not None
        canon = _canonicalize_existing_prefix(root, path)
        for p in (path, canon):
            if _is_same_path(p, self.archive_root):
                return True
            if p.name.casefold() == AUDIT_LOG_FILENAME.casefold():
                return True
            if self.audit_log_path is not None and _is_same_or_subpath(self.audit_log_path, p):
                return True
            if _is_same_or_subpath(p, self.archive_root):
                candidate_log = p / AUDIT_LOG_FILENAME
                if _lstat_or_none(candidate_log) is not None:
                    return True
        return False

    def _is_user_protected_path(self, path: Path) -> tuple[bool, str]:
        """Checks whether path is at or inside a user-registered protected subpath (8.3 & samestat aware)."""
        root = self._require_locked()
        if not self._protected_abs_paths:
            return False, ""

        canon_path = _canonicalize_existing_prefix(root, path)
        for prot_abs, prot_rel in zip(self._protected_abs_paths, self._protected_rel_paths):
            if _is_same_or_subpath(canon_path, prot_abs) or _is_same_or_subpath(path, prot_abs):
                return True, f"用户登记保护禁区 ({prot_rel})"

        # Secondary physical NTFS node verification for any existing ancestor/self
        prot_stats: list[tuple[os.stat_result, str]] = []
        for prot_abs, prot_rel in zip(self._protected_abs_paths, self._protected_rel_paths):
            pst = _lstat_or_none(prot_abs)
            if pst is not None:
                prot_stats.append((pst, prot_rel))

        if prot_stats:
            cur = root
            for seg in path.parts[len(root.parts) :]:
                cur = cur / seg
                cst = _lstat_or_none(cur)
                if cst is None:
                    break
                for pst, prot_rel in prot_stats:
                    if os.path.samestat(cst, pst):
                        return True, f"用户登记保护禁区 ({prot_rel})"

        return False, ""

    def _is_protected_workspace_path(self, path: Path, *, check_descendant_protection: bool = False) -> tuple[bool, str]:
        """Checks Invariant 6 protected paths (outside _agy_archive state machine).

        Note on nested .git:
        - Workspace root's own .git (idx == 0) is strictly protected.
        - Direct access into any sub-project's .git (or files inside it) is strictly protected.
        - Moving or archiving an intact sub-project folder that happens to contain its own .git is ALLOWED,
          unless that sub-project contains a user-registered protected_subpath.
        """
        root = self._require_locked()
        canon_path = _canonicalize_existing_prefix(root, path)

        if _is_same_path(canon_path, root):
            if check_descendant_protection and self._protected_abs_paths:
                return True, "工作区根目录包含受保护子路径"
            return False, ""

        rel_parts = canon_path.parts[len(root.parts) :]
        for idx, part in enumerate(rel_parts):
            p_cf = part.casefold()
            if idx == 0 and p_cf == ARCHIVE_DIR_NAME.casefold():
                return True, f"归档总目录 ({ARCHIVE_DIR_NAME})"
            if p_cf in DEFAULT_PROTECTED_NAMES:
                label = "工作区根默认保护目录" if idx == 0 else "默认保护元数据目录"
                return True, f"{label} ({part})"

        is_user_prot, user_reason = self._is_user_protected_path(canon_path)
        if is_user_prot:
            return True, user_reason

        if check_descendant_protection:
            for prot_abs, prot_rel in zip(self._protected_abs_paths, self._protected_rel_paths):
                if _is_same_or_subpath(prot_abs, canon_path) or _is_same_or_subpath(prot_abs, path):
                    return True, f"包含用户登记的受保护子路径 ({prot_rel})"

        return False, ""

    def _ensure_safe_parent_dirs(self, parent_dir: Path) -> None:
        """Creates missing parent directories safely without traversing reparse points or overwriting files."""
        root = self._require_locked()
        if _is_same_path(parent_dir, root):
            return
        rel_parts = parent_dir.parts[len(root.parts) :]
        cur = root
        for seg in rel_parts:
            cur = cur / seg
            st = _lstat_or_none(cur)
            if st is not None:
                if _is_reparse_stat(st):
                    raise SafeFsError(
                        "ReparsePointForbiddenError",
                        f"父目录路径命中符号链接或 Reparse Point: {self._to_rel_posix(cur)}",
                    )
                if not stat.S_ISDIR(st.st_mode):
                    raise SafeFsError(
                        "TargetAlreadyExistsError",
                        f"父目录路径位置已存在同名文件，无法创建目录: {self._to_rel_posix(cur)}",
                    )
            else:
                os.mkdir(cur)

    def _append_audit(
        self,
        *,
        op: str,
        status: str,
        src: str = "",
        dst: str = "",
        size_bytes: int = 0,
        reason: str = "",
        error_code: str = "",
        extra: dict[str, Any] | None = None,
    ) -> None:
        if self.active_root is None:
            return
        self._ensure_active_batch_ready()
        assert self.audit_log_path is not None

        record: dict[str, Any] = {
            "ts": _now_iso(),
            "op": op,
            "status": status,
            "src": src,
            "dst": dst,
            "size_bytes": size_bytes,
            "over_100mb": size_bytes >= LARGE_FILE_BYTES,
            "reason": reason,
        }
        if error_code:
            record["error_code"] = error_code
        if extra:
            record.update(extra)

        with open(self.audit_log_path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            fh.flush()

    def _calc_path_size_no_reparse(self, path: Path, *, fail_on_reparse_child: bool = False) -> int:
        st = _lstat_or_none(path)
        if st is None:
            return 0
        if _is_reparse_stat(st):
            if fail_on_reparse_child:
                raise SafeFsError(
                    "ReparsePointForbiddenError",
                    f"源路径本身是符号链接或 Reparse Point: {self._to_rel_posix(path)}",
                )
            return 0
        if stat.S_ISREG(st.st_mode):
            return st.st_size
        if not stat.S_ISDIR(st.st_mode):
            return 0

        total = 0
        stack = [path]
        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        try:
                            est = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if _is_reparse_stat(est):
                            if fail_on_reparse_child:
                                raise SafeFsError(
                                    "ReparsePointForbiddenError",
                                    f"目录内部包含符号链接或 Reparse Point ({self._to_rel_posix(Path(entry.path))})，拒绝执行穿透复制。",
                                )
                            continue
                        if stat.S_ISREG(est.st_mode):
                            total += est.st_size
                        elif stat.S_ISDIR(est.st_mode):
                            stack.append(Path(entry.path))
            except OSError:
                if fail_on_reparse_child:
                    raise
        return total

    # -------------------------------------------------------------------------
    # Tool 1: get_session_status
    # -------------------------------------------------------------------------
    def get_session_status(self) -> dict[str, Any]:
        batch_exists = bool(
            self.batch_dir is not None
            and self.audit_log_path is not None
            and _lstat_or_none(self.batch_dir) is not None
            and _lstat_or_none(self.audit_log_path) is not None
        )
        return {
            "ok": True,
            "locked": self.active_root is not None,
            "active_root": str(self.active_root) if self.active_root else None,
            "archive_root": str(self.archive_root) if self.archive_root else None,
            "batch_id": self.batch_id,
            "current_archive_batch_dir": str(self.batch_dir) if self.batch_dir else None,
            "audit_log_path": str(self.audit_log_path) if self.audit_log_path else None,
            "archive_batch_exists_on_disk": batch_exists,
            "default_protected_names": sorted(DEFAULT_PROTECTED_NAMES),
            "registered_protected_subpaths": list(self._protected_rel_paths),
            "operation_counts": dict(self.op_counts),
        }

    # -------------------------------------------------------------------------
    # Tool 2: lock_workspace
    # -------------------------------------------------------------------------
    def lock_workspace(
        self,
        root_path: str,
        protected_subpaths: list[str] | None = None,
        batch_label: str = "",
    ) -> dict[str, Any]:
        try:
            resolved_root = self._validate_not_high_risk_root(root_path)

            same_root = self.active_root is not None and _is_same_path(resolved_root, self.active_root)
            storage_missing = (
                self.archive_root is None
                or self.batch_dir is None
                or self.audit_log_path is None
                or _lstat_or_none(self.archive_root) is None
                or _lstat_or_none(self.batch_dir) is None
                or _lstat_or_none(self.audit_log_path) is None
            )
            has_new_label = bool((batch_label or "").strip())

            if not same_root:
                self._init_batch_storage(resolved_root, batch_label=batch_label)
                self.active_root = resolved_root
                self._protected_rel_paths = []
                self._protected_abs_paths = []
                self.op_counts = {
                    "create_directory": 0,
                    "copy_item": 0,
                    "move_or_rename": 0,
                    "archive_item": 0,
                    "blocked_or_error": 0,
                }
                lock_mode = "locked_new_root"
            elif storage_missing or has_new_label:
                self._init_batch_storage(resolved_root, batch_label=batch_label)
                lock_mode = "reinitialized_batch_same_root"
            else:
                lock_mode = "updated_same_root"

            added: list[str] = []
            if protected_subpaths:
                add_res = self.add_protected_paths(list(protected_subpaths))
                if not add_res.get("ok"):
                    return add_res
                added = add_res.get("newly_added", [])

            return {
                "ok": True,
                "mode": lock_mode,
                "active_root": str(self.active_root),
                "current_archive_batch_dir": str(self.batch_dir),
                "audit_log_path": str(self.audit_log_path),
                "newly_added_protected_subpaths": added,
                "registered_protected_subpaths": list(self._protected_rel_paths),
                "default_protected_names": sorted(DEFAULT_PROTECTED_NAMES),
            }
        except SafeFsError as exc:
            return {
                "ok": False,
                "error_code": exc.error_code,
                "message": exc.message,
            }
        except OSError as exc:
            return {
                "ok": False,
                "error_code": "OSError",
                "message": f"初始化锁根与归档目录时发生系统错误: {exc}",
            }

    # -------------------------------------------------------------------------
    # Tool 3: add_protected_paths
    # -------------------------------------------------------------------------
    def add_protected_paths(self, subpaths: list[str]) -> dict[str, Any]:
        try:
            root = self._require_locked()
            if not isinstance(subpaths, list):
                raise SafeFsError("InvalidArgumentError", "subpaths 必须为字符串列表。")

            newly_added: list[str] = []
            existing_cf = {_norm_parts(p) for p in self._protected_abs_paths}

            for raw in subpaths:
                if not isinstance(raw, str) or not raw.strip():
                    continue
                lex_target = self._resolve_in_workspace(raw, allow_root=False, allow_leaf_reparse=True)
                target = _canonicalize_existing_prefix(root, lex_target)
                norm_key = _norm_parts(target)
                if norm_key not in existing_cf:
                    rel_posix = "/".join(target.parts[len(root.parts) :])
                    self._protected_abs_paths.append(target)
                    self._protected_rel_paths.append(rel_posix)
                    existing_cf.add(norm_key)
                    newly_added.append(rel_posix)

            return {
                "ok": True,
                "newly_added": newly_added,
                "registered_protected_subpaths": list(self._protected_rel_paths),
            }
        except SafeFsError as exc:
            return {"ok": False, "error_code": exc.error_code, "message": exc.message}

    # -------------------------------------------------------------------------
    # Tool 4: scan_workspace_overview
    # -------------------------------------------------------------------------
    def scan_workspace_overview(
        self,
        subpath: str = ".",
        max_depth: int = 3,
        force_full: bool = False,
    ) -> dict[str, Any]:
        try:
            self._require_locked()
            max_depth = max(1, min(int(max_depth), 10))
            force_full = bool(force_full)
            scan_root = self._resolve_in_workspace(subpath, allow_root=True, allow_leaf_reparse=False)
            st = _lstat_or_none(scan_root)
            if st is None:
                raise SafeFsError("PathNotFoundError", f"扫描路径不存在: {subpath}")
            if not stat.S_ISDIR(st.st_mode):
                raise SafeFsError("NotADirectoryError", f"扫描路径不是目录: {subpath}")

            # Build lightweight top-level preview in case deep scan pauses on soft limit
            top_level_preview: list[dict[str, Any]] = []
            try:
                with os.scandir(scan_root) as top_it:
                    for idx, entry in enumerate(top_it):
                        if idx >= 100:
                            break
                        try:
                            est = entry.stat(follow_symlinks=False)
                            etype = (
                                "reparse_point"
                                if _is_reparse_stat(est)
                                else ("directory" if stat.S_ISDIR(est.st_mode) else "file")
                            )
                        except OSError:
                            etype = "unknown"
                        top_level_preview.append({"name": entry.name, "type": etype})
                top_level_preview.sort(key=lambda x: (x["type"] != "directory", x["name"].casefold()))
            except OSError:
                pass

            skipped_reparse_points: list[str] = []
            large_files_over_100mb: list[dict[str, Any]] = []
            total_files = 0
            total_dirs = 0
            total_bytes = 0

            def _scan_dir(cur_dir: Path, depth: int) -> dict[str, Any]:
                nonlocal total_files, total_dirs, total_bytes
                rel_dir = self._to_rel_posix(cur_dir)
                is_prot, prot_reason = self._is_protected_workspace_path(cur_dir)
                direct_files = 0
                direct_bytes = 0
                subtree_files = 0
                subtree_bytes = 0
                children_nodes: list[dict[str, Any]] = []

                entries_raw: list[os.DirEntry[str]] = []
                try:
                    with os.scandir(cur_dir) as it:
                        for entry in it:
                            entries_raw.append(entry)
                            if not force_full and len(entries_raw) > SINGLE_DIR_ENTRY_SOFT_LIMIT:
                                raise _ScanSoftLimitExceeded(
                                    trigger_path=rel_dir,
                                    reason=(
                                        f"目录 '{rel_dir}' 内部条目数超过单目录软阈值 "
                                        f"({SINGLE_DIR_ENTRY_SOFT_LIMIT} 项)"
                                    ),
                                )
                    entries = sorted(
                        entries_raw,
                        key=lambda e: (not e.is_dir(follow_symlinks=False), e.name.casefold()),
                    )
                except _ScanSoftLimitExceeded:
                    raise
                except OSError as exc:
                    return {
                        "path": rel_dir,
                        "is_protected": is_prot,
                        "error": str(exc),
                    }

                for entry in entries:
                    entry_path = Path(entry.path)
                    entry_rel = self._to_rel_posix(entry_path)
                    try:
                        est = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue

                    if _is_reparse_stat(est):
                        skipped_reparse_points.append(entry_rel)
                        if depth < max_depth:
                            children_nodes.append(
                                {
                                    "name": entry.name,
                                    "path": entry_rel,
                                    "type": "reparse_point",
                                    "tag": "[SKIPPED_REPARSE_POINT]",
                                    "is_reparse_point": True,
                                }
                            )
                        continue

                    if stat.S_ISREG(est.st_mode):
                        sz = est.st_size
                        direct_files += 1
                        direct_bytes += sz
                        subtree_files += 1
                        subtree_bytes += sz
                        total_files += 1
                        total_bytes += sz

                        if not force_full and total_files > TOTAL_SCAN_FILE_SOFT_LIMIT:
                            raise _ScanSoftLimitExceeded(
                                trigger_path=rel_dir,
                                reason=(
                                    f"累计扫描文件总数超过全局软阈值 ({TOTAL_SCAN_FILE_SOFT_LIMIT} 个文件，"
                                    f"触发位置: '{rel_dir}')"
                                ),
                            )

                        if sz >= LARGE_FILE_BYTES:
                            e_prot, _ = self._is_protected_workspace_path(entry_path)
                            large_files_over_100mb.append(
                                {
                                    "path": entry_rel,
                                    "size_bytes": sz,
                                    "size_human": _human_size(sz),
                                    "over_100mb": True,
                                    "is_protected": e_prot,
                                }
                            )
                    elif stat.S_ISDIR(est.st_mode):
                        total_dirs += 1
                        if entry.name.casefold() in DEEP_SKIP_SYSTEM_META_NAMES:
                            if depth < max_depth:
                                children_nodes.append(
                                    {
                                        "name": entry.name,
                                        "path": entry_rel,
                                        "type": "directory",
                                        "is_protected": True,
                                        "tag": "[PROTECTED_SYSTEM_META]",
                                    }
                                )
                            continue

                        is_user_prot, user_prot_reason = self._is_user_protected_path(entry_path)
                        if is_user_prot:
                            if depth < max_depth:
                                children_nodes.append(
                                    {
                                        "name": entry.name,
                                        "path": entry_rel,
                                        "type": "directory",
                                        "is_protected": True,
                                        "protected_reason": user_prot_reason,
                                        "tag": "[PROTECTED_USER_ZONE]",
                                    }
                                )
                            continue

                        child_summary = _scan_dir(entry_path, depth + 1)
                        subtree_files += child_summary.get("subtree_file_count", 0)
                        subtree_bytes += child_summary.get("subtree_size_bytes", 0)
                        if depth < max_depth:
                            children_nodes.append(child_summary)

                node: dict[str, Any] = {
                    "name": cur_dir.name if rel_dir != "." else ".",
                    "path": rel_dir,
                    "type": "directory",
                    "is_protected": is_prot,
                    "direct_file_count": direct_files,
                    "direct_size_bytes": direct_bytes,
                    "direct_size_human": _human_size(direct_bytes),
                    "subtree_file_count": subtree_files,
                    "subtree_size_bytes": subtree_bytes,
                    "subtree_size_human": _human_size(subtree_bytes),
                }
                if prot_reason:
                    node["protected_reason"] = prot_reason
                if depth < max_depth and children_nodes:
                    node["children"] = children_nodes
                return node

            try:
                skeleton = _scan_dir(scan_root, 0)
            except _ScanSoftLimitExceeded as limit_exc:
                return {
                    "ok": True,
                    "requires_confirmation": True,
                    "active_root": str(self.active_root),
                    "scanned_subpath": self._to_rel_posix(scan_root),
                    "trigger_directory": limit_exc.trigger_path,
                    "scanned_files_before_pause": total_files,
                    "thresholds": {
                        "single_dir_entries": SINGLE_DIR_ENTRY_SOFT_LIMIT,
                        "total_files": TOTAL_SCAN_FILE_SOFT_LIMIT,
                    },
                    "registered_protected_subpaths": list(self._protected_rel_paths),
                    "top_level_preview": top_level_preview,
                    "message": (
                        f"{limit_exc.reason}。内部存在大量文件，确定要全部加载吗？"
                        "请先询问用户：若用户确认全量加载，请重新调用 scan_workspace_overview 并传 force_full=True；"
                        "若该海量目录无需整理，可先调用 add_protected_paths 将其加入保护禁区跳过后再扫描。"
                    ),
                }

            large_files_over_100mb.sort(key=lambda item: (-item["size_bytes"], item["path"]))

            return {
                "ok": True,
                "requires_confirmation": False,
                "active_root": str(self.active_root),
                "scanned_subpath": self._to_rel_posix(scan_root),
                "max_depth": max_depth,
                "force_full": force_full,
                "summary": {
                    "total_files": total_files,
                    "total_directories": total_dirs,
                    "total_size_bytes": total_bytes,
                    "total_size_human": _human_size(total_bytes),
                    "large_files_over_100mb_count": len(large_files_over_100mb),
                    "skipped_reparse_points_count": len(skipped_reparse_points),
                },
                "registered_protected_subpaths": list(self._protected_rel_paths),
                "large_files_over_100mb": large_files_over_100mb,
                "skipped_reparse_points": skipped_reparse_points,
                "directory_tree": skeleton,
            }
        except SafeFsError as exc:
            return {"ok": False, "error_code": exc.error_code, "message": exc.message}

    # -------------------------------------------------------------------------
    # Tool 5: list_directory
    # -------------------------------------------------------------------------
    def list_directory(self, path: str = ".", force_full: bool = False) -> dict[str, Any]:
        try:
            self._require_locked()
            force_full = bool(force_full)
            target = self._resolve_in_workspace(path, allow_root=True, allow_leaf_reparse=False)
            rel_target = self._to_rel_posix(target)
            st = _lstat_or_none(target)
            if st is None:
                raise SafeFsError("PathNotFoundError", f"目录不存在: {path}")
            if not stat.S_ISDIR(st.st_mode):
                raise SafeFsError("NotADirectoryError", f"目标路径不是目录: {path}")

            entries_raw: list[os.DirEntry[str]] = []
            with os.scandir(target) as it:
                for entry in it:
                    entries_raw.append(entry)
                    if not force_full and len(entries_raw) > SINGLE_DIR_ENTRY_SOFT_LIMIT:
                        return {
                            "ok": True,
                            "requires_confirmation": True,
                            "path": rel_target,
                            "soft_limit": SINGLE_DIR_ENTRY_SOFT_LIMIT,
                            "message": (
                                f"目录 '{rel_target}' 内条目超过 {SINGLE_DIR_ENTRY_SOFT_LIMIT} 项。"
                                "内部存在大量文件，确定要全部加载吗？请询问用户；"
                                "若用户确认全量加载，请重新调用 list_directory 并传 force_full=True。"
                            ),
                        }

            entries = sorted(entries_raw, key=lambda e: (not e.is_dir(follow_symlinks=False), e.name.casefold()))
            items: list[dict[str, Any]] = []
            for entry in entries:
                entry_path = Path(entry.path)
                entry_rel = self._to_rel_posix(entry_path)
                est = entry.stat(follow_symlinks=False)
                is_rep = _is_reparse_stat(est)
                is_prot, prot_reason = self._is_protected_workspace_path(entry_path)

                if is_rep:
                    item_type = "reparse_point"
                    sz = 0
                elif stat.S_ISDIR(est.st_mode):
                    item_type = "directory"
                    sz = 0
                elif stat.S_ISREG(est.st_mode):
                    item_type = "file"
                    sz = est.st_size
                else:
                    item_type = "other"
                    sz = 0

                mtime_iso = datetime.fromtimestamp(est.st_mtime).astimezone().isoformat(timespec="seconds")
                row: dict[str, Any] = {
                    "name": entry.name,
                    "path": entry_rel,
                    "type": item_type,
                    "size_bytes": sz,
                    "size_human": _human_size(sz),
                    "over_100mb": bool(item_type == "file" and sz >= LARGE_FILE_BYTES),
                    "mtime": mtime_iso,
                    "is_protected": is_prot,
                    "is_reparse_point": is_rep,
                }
                if is_rep:
                    row["note"] = "[SKIPPED_REPARSE_POINT]"
                if prot_reason:
                    row["protected_reason"] = prot_reason
                items.append(row)

            return {
                "ok": True,
                "requires_confirmation": False,
                "path": rel_target,
                "count": len(items),
                "items": items,
            }
        except SafeFsError as exc:
            return {"ok": False, "error_code": exc.error_code, "message": exc.message}
        except OSError as exc:
            return {"ok": False, "error_code": "OSError", "message": str(exc)}

    # -------------------------------------------------------------------------
    # Tool 6: stat_path
    # -------------------------------------------------------------------------
    def stat_path(self, path: str) -> dict[str, Any]:
        try:
            self._require_locked()
            target = self._resolve_in_workspace(path, allow_root=True, allow_leaf_reparse=True)
            rel_posix = self._to_rel_posix(target)
            st = _lstat_or_none(target)
            if st is None:
                return {
                    "ok": True,
                    "exists": False,
                    "path": rel_posix,
                }

            is_rep = _is_reparse_stat(st)
            is_prot, prot_reason = self._is_protected_workspace_path(target)
            if is_rep:
                item_type = "reparse_point"
                sz = 0
            elif stat.S_ISDIR(st.st_mode):
                item_type = "directory"
                sz = 0
            elif stat.S_ISREG(st.st_mode):
                item_type = "file"
                sz = st.st_size
            else:
                item_type = "other"
                sz = 0

            res: dict[str, Any] = {
                "ok": True,
                "exists": True,
                "name": target.name if rel_posix != "." else ".",
                "path": rel_posix,
                "type": item_type,
                "size_bytes": sz,
                "size_human": _human_size(sz),
                "over_100mb": bool(item_type == "file" and sz >= LARGE_FILE_BYTES),
                "mtime": datetime.fromtimestamp(st.st_mtime).astimezone().isoformat(timespec="seconds"),
                "ctime": datetime.fromtimestamp(st.st_ctime).astimezone().isoformat(timespec="seconds"),
                "is_protected": is_prot,
                "is_reparse_point": is_rep,
            }
            if is_rep:
                res["note"] = "[SKIPPED_REPARSE_POINT]"
            if prot_reason:
                res["protected_reason"] = prot_reason
            return res
        except SafeFsError as exc:
            return {"ok": False, "error_code": exc.error_code, "message": exc.message}

    # -------------------------------------------------------------------------
    # Tool 7: search_files
    # -------------------------------------------------------------------------
    def search_files(
        self,
        pattern: str,
        subpath: str = ".",
        force_full: bool = False,
    ) -> dict[str, Any]:
        try:
            self._require_locked()
            force_full = bool(force_full)
            if not isinstance(pattern, str) or not pattern.strip():
                raise SafeFsError("InvalidArgumentError", "pattern 不能为空。")

            search_root = self._resolve_in_workspace(subpath, allow_root=True, allow_leaf_reparse=False)
            rel_search_root = self._to_rel_posix(search_root)
            st = _lstat_or_none(search_root)
            if st is None:
                raise SafeFsError("PathNotFoundError", f"检索子目录不存在: {subpath}")
            if not stat.S_ISDIR(st.st_mode):
                raise SafeFsError("NotADirectoryError", f"检索子路径不是目录: {subpath}")

            pat_cf = pattern.strip().replace("\\", "/").casefold()
            match_rel_path = "/" in pat_cf

            matches: list[dict[str, Any]] = []
            skipped_reparse: list[str] = []
            scanned_files = 0
            stack = [search_root]

            while stack:
                cur = stack.pop()
                rel_cur = self._to_rel_posix(cur)
                entries_raw: list[os.DirEntry[str]] = []
                try:
                    with os.scandir(cur) as it:
                        for entry in it:
                            entries_raw.append(entry)
                            if not force_full and len(entries_raw) > SINGLE_DIR_ENTRY_SOFT_LIMIT:
                                return {
                                    "ok": True,
                                    "requires_confirmation": True,
                                    "pattern": pattern,
                                    "subpath": rel_search_root,
                                    "trigger_directory": rel_cur,
                                    "scanned_files_before_pause": scanned_files,
                                    "message": (
                                        f"检索至目录 '{rel_cur}' 时发现单目录条目超过 {SINGLE_DIR_ENTRY_SOFT_LIMIT} 项。"
                                        "内部存在大量文件，确定要全部加载吗？请询问用户；"
                                        "确认后可重新调用 search_files 并传 force_full=True，或将该目录划入保护禁区跳过。"
                                    ),
                                }
                    entries = sorted(entries_raw, key=lambda e: e.name.casefold(), reverse=True)
                except OSError:
                    continue

                for entry in entries:
                    ep = Path(entry.path)
                    erel = self._to_rel_posix(ep)
                    try:
                        est = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue

                    if _is_reparse_stat(est):
                        skipped_reparse.append(erel)
                        continue

                    is_dir = stat.S_ISDIR(est.st_mode)
                    if is_dir:
                        if entry.name.casefold() in DEEP_SKIP_SYSTEM_META_NAMES:
                            continue
                        is_user_prot, _ = self._is_user_protected_path(ep)
                        if is_user_prot:
                            continue
                    elif stat.S_ISREG(est.st_mode):
                        scanned_files += 1
                        if not force_full and scanned_files > TOTAL_SCAN_FILE_SOFT_LIMIT:
                            return {
                                "ok": True,
                                "requires_confirmation": True,
                                "pattern": pattern,
                                "subpath": rel_search_root,
                                "trigger_directory": rel_cur,
                                "scanned_files_before_pause": scanned_files,
                                "message": (
                                    f"累计检索文件数已超过 {TOTAL_SCAN_FILE_SOFT_LIMIT} 个（触发目录: '{rel_cur}'）。"
                                    "内部存在大量文件，确定要全部加载吗？请询问用户，确认后传 force_full=True。"
                                ),
                            }

                    target_str = erel.casefold() if match_rel_path else entry.name.casefold()
                    if fnmatch.fnmatchcase(target_str, pat_cf):
                        sz = est.st_size if stat.S_ISREG(est.st_mode) else 0
                        is_prot, _ = self._is_protected_workspace_path(ep)
                        matches.append(
                            {
                                "name": entry.name,
                                "path": erel,
                                "type": "directory" if is_dir else "file",
                                "size_bytes": sz,
                                "size_human": _human_size(sz),
                                "over_100mb": bool(not is_dir and sz >= LARGE_FILE_BYTES),
                                "is_protected": is_prot,
                            }
                        )

                    if is_dir:
                        stack.append(ep)

            matches.sort(key=lambda item: item["path"].casefold())
            return {
                "ok": True,
                "requires_confirmation": False,
                "pattern": pattern,
                "subpath": rel_search_root,
                "count": len(matches),
                "matches": matches,
                "skipped_reparse_points": skipped_reparse,
            }
        except SafeFsError as exc:
            return {"ok": False, "error_code": exc.error_code, "message": exc.message}

    # -------------------------------------------------------------------------
    # Tool 8: create_directory
    # -------------------------------------------------------------------------
    def create_directory(self, path: str) -> dict[str, Any]:
        rel_target = path
        try:
            self._require_locked()
            self._ensure_active_batch_ready()
            target = self._resolve_in_workspace(path, allow_root=False, allow_leaf_reparse=False)
            rel_target = self._to_rel_posix(target)

            if self._is_in_archive(target):
                if target.name.casefold() == AUDIT_LOG_FILENAME.casefold():
                    raise SafeFsError("AuditProtectedError", f"严禁使用审计日志保留名称创建目录: {rel_target}")
            else:
                is_prot, prot_reason = self._is_protected_workspace_path(target)
                if is_prot:
                    raise SafeFsError("ProtectedPathError", f"禁止在受保护路径内创建目录 ({prot_reason}): {rel_target}")

            st = _lstat_or_none(target)
            if st is not None:
                if stat.S_ISDIR(st.st_mode):
                    self._append_audit(
                        op="create_directory",
                        status="ok",
                        dst=rel_target,
                        reason="目录已存在（幂等放行）",
                        extra={"already_existed": True},
                    )
                    self.op_counts["create_directory"] += 1
                    return {
                        "ok": True,
                        "path": rel_target,
                        "already_existed": True,
                    }
                raise SafeFsError("TargetAlreadyExistsError", f"目标路径已存在同名文件，无法创建目录: {rel_target}")

            self._ensure_safe_parent_dirs(target.parent)
            os.mkdir(target)
            self._append_audit(
                op="create_directory",
                status="ok",
                dst=rel_target,
                reason="新建目录",
                extra={"already_existed": False},
            )
            self.op_counts["create_directory"] += 1
            return {
                "ok": True,
                "path": rel_target,
                "already_existed": False,
            }
        except SafeFsError as exc:
            if self.active_root is not None:
                self.op_counts["blocked_or_error"] += 1
                self._append_audit(
                    op="create_directory",
                    status="blocked",
                    dst=rel_target,
                    error_code=exc.error_code,
                    reason=exc.message,
                )
            return {"ok": False, "error_code": exc.error_code, "message": exc.message}
        except OSError as exc:
            if self.active_root is not None:
                self.op_counts["blocked_or_error"] += 1
                self._append_audit(
                    op="create_directory",
                    status="error",
                    dst=rel_target,
                    error_code="OSError",
                    reason=str(exc),
                )
            return {"ok": False, "error_code": "OSError", "message": str(exc)}

    # -------------------------------------------------------------------------
    # Tool 9: copy_item
    # -------------------------------------------------------------------------
    def copy_item(self, src: str, dst: str, reason: str = "") -> dict[str, Any]:
        src_rel = src
        dst_rel = dst
        dst_p: Path | None = None
        try:
            root = self._require_locked()
            self._ensure_active_batch_ready()
            src_p = self._resolve_in_workspace(src, allow_root=False, allow_leaf_reparse=False)
            dst_p = self._resolve_in_workspace(dst, allow_root=False, allow_leaf_reparse=False)
            src_rel = self._to_rel_posix(src_p)
            dst_rel = self._to_rel_posix(dst_p)

            if self._is_in_archive(src_p):
                raise SafeFsError(
                    "ArchiveOutflowForbiddenError",
                    f"归档池单向阀拦截：严禁从 _agy_archive 复制文件到外部或内部 ({src_rel} -> {dst_rel})。",
                )
            if self._is_in_archive(dst_p):
                raise SafeFsError(
                    "ArchiveFlowForbiddenError",
                    f"严禁使用 copy_item 向 _agy_archive 写入副本，归档请调用 archive_item ({src_rel} -> {dst_rel})。",
                )

            canon_src = _canonicalize_existing_prefix(root, src_p)
            src_prot, src_prot_reason = self._is_protected_workspace_path(src_p)
            if src_prot and any(part.casefold() in DEFAULT_PROTECTED_NAMES for part in canon_src.parts[len(root.parts) :]):
                raise SafeFsError("ProtectedPathError", f"禁止复制系统元数据保护路径 ({src_prot_reason}): {src_rel}")

            dst_prot, dst_prot_reason = self._is_protected_workspace_path(dst_p)
            if dst_prot:
                raise SafeFsError("ProtectedPathError", f"禁止向受保护禁区内部写入副本 ({dst_prot_reason}): {dst_rel}")

            src_st = _lstat_or_none(src_p)
            if src_st is None:
                raise SafeFsError("SourceNotFoundError", f"源路径不存在: {src_rel}")

            if _lstat_or_none(dst_p) is not None:
                raise SafeFsError("TargetAlreadyExistsError", f"目标路径已存在，严格禁止覆盖: {dst_rel}")

            if stat.S_ISDIR(src_st.st_mode) and _is_same_or_subpath(dst_p, src_p):
                raise SafeFsError("InvalidCopyTargetError", f"严禁将目录复制到其自身子目录中: {src_rel} -> {dst_rel}")

            total_size = self._calc_path_size_no_reparse(src_p, fail_on_reparse_child=True)

            self._ensure_safe_parent_dirs(dst_p.parent)

            if stat.S_ISREG(src_st.st_mode):
                self._copy_single_file_exclusive(src_p, dst_p, src_st)
            elif stat.S_ISDIR(src_st.st_mode):
                self._copy_dir_tree_exclusive(src_p, dst_p, src_st)
            else:
                raise SafeFsError("UnsupportedFileTypeError", f"不支持复制特殊文件类型: {src_rel}")

            self._append_audit(
                op="copy_item",
                status="ok",
                src=src_rel,
                dst=dst_rel,
                size_bytes=total_size,
                reason=reason,
            )
            self.op_counts["copy_item"] += 1
            return {
                "ok": True,
                "src": src_rel,
                "dst": dst_rel,
                "size_bytes": total_size,
                "size_human": _human_size(total_size),
                "over_100mb": total_size >= LARGE_FILE_BYTES,
                "reason": reason,
            }
        except SafeFsError as exc:
            if self.active_root is not None:
                self.op_counts["blocked_or_error"] += 1
                self._append_audit(
                    op="copy_item",
                    status="blocked",
                    src=src_rel,
                    dst=dst_rel,
                    error_code=exc.error_code,
                    reason=exc.message,
                )
            return {"ok": False, "error_code": exc.error_code, "message": exc.message}
        except OSError as exc:
            partial_exists = bool(dst_p is not None and _lstat_or_none(dst_p) is not None)
            if self.active_root is not None:
                self.op_counts["blocked_or_error"] += 1
                self._append_audit(
                    op="copy_item",
                    status="error",
                    src=src_rel,
                    dst=dst_rel,
                    error_code="FileLockOrIOError",
                    reason=f"{exc} (原因备注: {reason})",
                    extra={"partial_dst_exists": partial_exists},
                )
            return {
                "ok": False,
                "error_code": "FileLockOrIOError",
                "partial_dst_exists": partial_exists,
                "message": f"复制过程中发生文件占用或系统 I/O 异常: {exc}",
            }

    @staticmethod
    def _copy_single_file_exclusive(src_file: Path, dst_file: Path, src_st: os.stat_result) -> None:
        with open(src_file, "rb") as rf:
            with open(dst_file, "xb") as wf:
                while True:
                    chunk = rf.read(1024 * 1024)
                    if not chunk:
                        break
                    wf.write(chunk)
                wf.flush()
        try:
            os.utime(dst_file, ns=(src_st.st_atime_ns, src_st.st_mtime_ns))
        except OSError:
            pass

    def _copy_dir_tree_exclusive(self, src_dir: Path, dst_dir: Path, src_st: os.stat_result) -> None:
        if _lstat_or_none(dst_dir) is not None:
            raise SafeFsError("TargetAlreadyExistsError", f"目标目录已存在，拒绝覆盖: {self._to_rel_posix(dst_dir)}")
        os.mkdir(dst_dir)
        with os.scandir(src_dir) as it:
            for entry in it:
                ep = Path(entry.path)
                est = entry.stat(follow_symlinks=False)
                if _is_reparse_stat(est):
                    raise SafeFsError(
                        "ReparsePointForbiddenError",
                        f"复制途中发现符号链接或 Reparse Point: {self._to_rel_posix(ep)}",
                    )
                child_dst = dst_dir / entry.name
                if stat.S_ISDIR(est.st_mode):
                    self._copy_dir_tree_exclusive(ep, child_dst, est)
                elif stat.S_ISREG(est.st_mode):
                    self._copy_single_file_exclusive(ep, child_dst, est)
        try:
            os.utime(dst_dir, ns=(src_st.st_atime_ns, src_st.st_mtime_ns))
        except OSError:
            pass

    # -------------------------------------------------------------------------
    # Tool 10: move_or_rename
    # -------------------------------------------------------------------------
    def move_or_rename(self, src: str, dst: str, reason: str = "") -> dict[str, Any]:
        src_rel = src
        dst_rel = dst
        try:
            self._require_locked()
            self._ensure_active_batch_ready()
            src_p = self._resolve_in_workspace(src, allow_root=False, allow_leaf_reparse=False)
            dst_p = self._resolve_in_workspace(dst, allow_root=False, allow_leaf_reparse=False)
            src_rel = self._to_rel_posix(src_p)
            dst_rel = self._to_rel_posix(dst_p)

            src_in_ar = self._is_in_archive(src_p)
            dst_in_ar = self._is_in_archive(dst_p)

            if self._is_audit_protected_target(src_p) or self._is_audit_protected_target(dst_p):
                raise SafeFsError(
                    "AuditProtectedError",
                    f"严禁移动、重命名或覆盖 _agy_archive 总目录、批次根或 audit_log.jsonl ({src_rel} -> {dst_rel})。",
                )
            if src_in_ar and not dst_in_ar:
                raise SafeFsError(
                    "ArchiveOutflowForbiddenError",
                    f"归档池单向阀硬拦截：一旦进入 _agy_archive，严禁移回工作区 ({src_rel} -> {dst_rel})。",
                )
            if not src_in_ar and dst_in_ar:
                raise SafeFsError(
                    "ArchiveFlowForbiddenError",
                    f"禁止用 move_or_rename 直接移入 _agy_archive，待删项归档请调用 archive_item ({src_rel} -> {dst_rel})。",
                )

            if not src_in_ar:
                src_prot, src_prot_reason = self._is_protected_workspace_path(src_p, check_descendant_protection=True)
                if src_prot:
                    raise SafeFsError(
                        "ProtectedPathError",
                        f"源路径命中受保护禁区 ({src_prot_reason})，严禁移动或重命名: {src_rel}",
                    )
                dst_prot, dst_prot_reason = self._is_protected_workspace_path(dst_p)
                if dst_prot:
                    raise SafeFsError(
                        "ProtectedPathError",
                        f"目标路径位于受保护禁区 ({dst_prot_reason})，严禁写入: {dst_rel}",
                    )

            src_st = _lstat_or_none(src_p)
            if src_st is None:
                raise SafeFsError("SourceNotFoundError", f"源路径不存在: {src_rel}")

            dst_st = _lstat_or_none(dst_p)
            is_case_only_rename = False
            if dst_st is not None:
                src_parent_st = _lstat_or_none(src_p.parent)
                dst_parent_st = _lstat_or_none(dst_p.parent)
                same_parent = (
                    src_parent_st is not None
                    and dst_parent_st is not None
                    and os.path.samestat(src_parent_st, dst_parent_st)
                )
                same_node = os.path.samestat(src_st, dst_st)
                if same_parent and same_node and src_p.name.casefold() == dst_p.name.casefold():
                    if src_p.name == dst_p.name:
                        raise SafeFsError("NoOpSamePathError", f"源路径与目标路径完全一致（含大小写）: {src_rel}")
                    is_case_only_rename = True
                else:
                    raise SafeFsError(
                        "TargetAlreadyExistsError",
                        f"目标路径已存在不同文件或目录节点，严格禁止覆盖: {dst_rel}",
                    )

            if not is_case_only_rename and stat.S_ISDIR(src_st.st_mode) and _is_same_or_subpath(dst_p, src_p):
                raise SafeFsError("InvalidMoveTargetError", f"严禁将目录移动到其自身子目录中: {src_rel} -> {dst_rel}")

            total_size = self._calc_path_size_no_reparse(src_p, fail_on_reparse_child=False)

            if is_case_only_rename:
                tmp_relay = src_p.parent / f".__agy_case_relay_{uuid.uuid4().hex[:10]}_{dst_p.name}"
                while _lstat_or_none(tmp_relay) is not None:
                    tmp_relay = src_p.parent / f".__agy_case_relay_{uuid.uuid4().hex[:10]}_{dst_p.name}"
                _win_move_atomic_no_overwrite(src_p, tmp_relay)
                try:
                    _win_move_atomic_no_overwrite(tmp_relay, dst_p)
                except Exception:
                    try:
                        _win_move_atomic_no_overwrite(tmp_relay, src_p)
                    except Exception:
                        pass
                    raise
            else:
                self._ensure_safe_parent_dirs(dst_p.parent)
                _win_move_atomic_no_overwrite(src_p, dst_p)

            self._append_audit(
                op="move_or_rename",
                status="ok",
                src=src_rel,
                dst=dst_rel,
                size_bytes=total_size,
                reason=reason,
                extra={"case_only_rename": is_case_only_rename, "inside_archive": src_in_ar},
            )
            self.op_counts["move_or_rename"] += 1
            return {
                "ok": True,
                "src": src_rel,
                "dst": dst_rel,
                "case_only_rename": is_case_only_rename,
                "inside_archive": src_in_ar,
                "size_bytes": total_size,
                "size_human": _human_size(total_size),
                "over_100mb": total_size >= LARGE_FILE_BYTES,
                "reason": reason,
            }
        except SafeFsError as exc:
            if self.active_root is not None:
                self.op_counts["blocked_or_error"] += 1
                self._append_audit(
                    op="move_or_rename",
                    status="blocked",
                    src=src_rel,
                    dst=dst_rel,
                    error_code=exc.error_code,
                    reason=exc.message,
                )
            return {"ok": False, "error_code": exc.error_code, "message": exc.message}
        except OSError as exc:
            if self.active_root is not None:
                self.op_counts["blocked_or_error"] += 1
                self._append_audit(
                    op="move_or_rename",
                    status="error",
                    src=src_rel,
                    dst=dst_rel,
                    error_code="FileLockOrIOError",
                    reason=f"{exc} (原因备注: {reason})",
                )
            return {
                "ok": False,
                "error_code": "FileLockOrIOError",
                "message": f"移动或重命名失败（可能被其他进程锁定）: {exc}",
            }

    # -------------------------------------------------------------------------
    # Tool 11: archive_item
    # -------------------------------------------------------------------------
    def archive_item(self, path: str, archive_subdir: str = "", reason: str = "") -> dict[str, Any]:
        src_rel = path
        dst_rel = ""
        try:
            root = self._require_locked()
            self._ensure_active_batch_ready()
            assert self.batch_dir is not None

            src_p = self._resolve_in_workspace(path, allow_root=False, allow_leaf_reparse=False)
            src_rel = self._to_rel_posix(src_p)

            if self._is_in_archive(src_p):
                raise SafeFsError(
                    "AlreadyArchivedError",
                    f"目标已在 _agy_archive 归档池内，池内二次分类请使用 move_or_rename: {src_rel}",
                )

            src_prot, src_prot_reason = self._is_protected_workspace_path(src_p, check_descendant_protection=True)
            if src_prot:
                raise SafeFsError(
                    "ProtectedPathError",
                    f"源路径命中受保护禁区 ({src_prot_reason})，严禁归档移除: {src_rel}",
                )

            src_st = _lstat_or_none(src_p)
            if src_st is None:
                raise SafeFsError("SourceNotFoundError", f"待归档路径不存在: {src_rel}")

            clean_sub = (archive_subdir or "").strip().replace("\\", "/").strip("/")
            if clean_sub:
                sub_parts = [seg for seg in clean_sub.split("/") if seg and seg != "."]
                if any(seg == ".." or ":" in seg or "\x00" in seg for seg in sub_parts):
                    raise SafeFsError("PathTraversalError", f"archive_subdir 包含非法路径段: {archive_subdir}")
                target_base = self.batch_dir.joinpath(*sub_parts) / src_p.name
            else:
                rel_parts = src_p.parts[len(root.parts) :]
                target_base = self.batch_dir.joinpath(*rel_parts)

            if target_base.name.casefold() == AUDIT_LOG_FILENAME.casefold() and _is_same_path(target_base.parent, self.batch_dir):
                target_base = self.batch_dir / f"{src_p.stem}_{uuid.uuid4().hex[:6]}{src_p.suffix}"

            final_dst = target_base
            collision_renamed = False
            while _lstat_or_none(final_dst) is not None:
                collision_renamed = True
                short_id = uuid.uuid4().hex[:6]
                if stat.S_ISREG(src_st.st_mode) and target_base.suffix:
                    new_name = f"{target_base.stem}_{short_id}{target_base.suffix}"
                else:
                    new_name = f"{target_base.name}_{short_id}"
                final_dst = target_base.parent / new_name

            dst_rel = self._to_rel_posix(final_dst)
            total_size = self._calc_path_size_no_reparse(src_p, fail_on_reparse_child=False)

            self._ensure_safe_parent_dirs(final_dst.parent)
            _win_move_atomic_no_overwrite(src_p, final_dst)

            self._append_audit(
                op="archive_item",
                status="ok",
                src=src_rel,
                dst=dst_rel,
                size_bytes=total_size,
                reason=reason,
                extra={
                    "original_rel_path": src_rel,
                    "archived_rel_path": dst_rel,
                    "collision_suffixed": collision_renamed,
                },
            )
            self.op_counts["archive_item"] += 1
            return {
                "ok": True,
                "original_rel_path": src_rel,
                "archived_rel_path": dst_rel,
                "collision_suffixed": collision_renamed,
                "size_bytes": total_size,
                "size_human": _human_size(total_size),
                "over_100mb": total_size >= LARGE_FILE_BYTES,
                "reason": reason,
            }
        except SafeFsError as exc:
            if self.active_root is not None:
                self.op_counts["blocked_or_error"] += 1
                self._append_audit(
                    op="archive_item",
                    status="blocked",
                    src=src_rel,
                    dst=dst_rel,
                    error_code=exc.error_code,
                    reason=exc.message,
                )
            return {"ok": False, "error_code": exc.error_code, "message": exc.message}
        except OSError as exc:
            if self.active_root is not None:
                self.op_counts["blocked_or_error"] += 1
                self._append_audit(
                    op="archive_item",
                    status="error",
                    src=src_rel,
                    dst=dst_rel,
                    error_code="FileLockOrIOError",
                    reason=f"{exc} (原因备注: {reason})",
                )
            return {
                "ok": False,
                "error_code": "FileLockOrIOError",
                "message": f"归档移动失败（可能被其他进程锁定）: {exc}",
            }

    # -------------------------------------------------------------------------
    # Tool 12: get_audit_report
    # -------------------------------------------------------------------------
    def get_audit_report(self) -> dict[str, Any]:
        try:
            self._require_locked()
            self._ensure_active_batch_ready()
            assert self.audit_log_path is not None and self.batch_dir is not None

            created_directories: list[dict[str, Any]] = []
            copied_items: list[dict[str, Any]] = []
            moved_or_renamed_items: list[dict[str, Any]] = []
            archived_items: list[dict[str, Any]] = []
            blocked_or_errors: list[dict[str, Any]] = []
            total_entries = 0

            if _lstat_or_none(self.audit_log_path) is not None:
                with open(self.audit_log_path, "r", encoding="utf-8") as fh:
                    for line_no, raw_line in enumerate(fh, start=1):
                        stripped = raw_line.strip()
                        if not stripped:
                            continue
                        total_entries += 1
                        entry = json.loads(stripped)
                        entry["line_no"] = line_no
                        status = entry.get("status")
                        op = entry.get("op")
                        if status in ("blocked", "error"):
                            blocked_or_errors.append(entry)
                        elif op == "create_directory":
                            created_directories.append(entry)
                        elif op == "copy_item":
                            copied_items.append(entry)
                        elif op == "move_or_rename":
                            moved_or_renamed_items.append(entry)
                        elif op == "archive_item":
                            archived_items.append(entry)
                        else:
                            blocked_or_errors.append(entry)

            return {
                "ok": True,
                "active_root": str(self.active_root),
                "batch_id": self.batch_id,
                "archive_batch_dir": str(self.batch_dir),
                "audit_log_path": str(self.audit_log_path),
                "registered_protected_subpaths": list(self._protected_rel_paths),
                "counts": {
                    "total_log_entries": total_entries,
                    "created_directories": len(created_directories),
                    "copied_items": len(copied_items),
                    "moved_or_renamed_items": len(moved_or_renamed_items),
                    "archived_items": len(archived_items),
                    "blocked_or_errors": len(blocked_or_errors),
                },
                "created_directories": created_directories,
                "copied_items": copied_items,
                "moved_or_renamed_items": moved_or_renamed_items,
                "archived_items": archived_items,
                "blocked_or_errors": blocked_or_errors,
            }
        except SafeFsError as exc:
            return {"ok": False, "error_code": exc.error_code, "message": exc.message}
        except Exception as exc:
            return {"ok": False, "error_code": "AuditReadError", "message": f"解析审计日志失败: {exc}"}


# =============================================================================
# Pure-Stdlib MCP JSON-RPC 2.0 Stdio Transport Layer
# =============================================================================

ENGINE = SafeFsEngine()

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "get_session_status",
        "description": "查询当前安全整理会话状态：active_root、当前归档批次路径、已注册保护路径列表及累计操作计数。",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "title": "get_session_statusArguments",
        },
    },
    {
        "name": "lock_workspace",
        "description": "锁定待整理工作区根目录，校验系统高危目录黑名单，注册单向追加保护路径，并初始化 _agy_archive/<批次>/audit_log.jsonl。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "root_path": {"title": "Root Path", "type": "string"},
                "protected_subpaths": {
                    "default": [],
                    "items": {"type": "string"},
                    "title": "Protected Subpaths",
                    "type": "array",
                },
                "batch_label": {"default": "", "title": "Batch Label", "type": "string"},
            },
            "required": ["root_path"],
            "title": "lock_workspaceArguments",
        },
    },
    {
        "name": "add_protected_paths",
        "description": "向当前锁定工作区单向追加不可移动、不可归档、不可写入的相对子路径列表（只增不减）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "subpaths": {
                    "items": {"type": "string"},
                    "title": "Subpaths",
                    "type": "array",
                }
            },
            "required": ["subpaths"],
            "title": "add_protected_pathsArguments",
        },
    },
    {
        "name": "scan_workspace_overview",
        "description": (
            "快速只读扫描目录骨架、各目录文件数与总大小、跳过的符号链接清单、受保护目录标记及 >=100MB 大文件清单。"
            "默认开启文件量软门控（单目录 >500 或总计 >2000 个文件时暂停并请求用户确认，确认后传 force_full=True）。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "subpath": {"default": ".", "title": "Subpath", "type": "string"},
                "max_depth": {"default": 3, "title": "Max Depth", "type": "integer"},
                "force_full": {"default": False, "title": "Force Full", "type": "boolean"},
            },
            "title": "scan_workspace_overviewArguments",
        },
    },
    {
        "name": "list_directory",
        "description": (
            "列出单层目录明细（名称、类型、字节大小、可读体积、over_100mb 标记、修改时间、保护态与 Reparse Point 标记）。"
            "单目录超过 500 项时默认暂停询问，确认全量加载传 force_full=True。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"default": ".", "title": "Path", "type": "string"},
                "force_full": {"default": False, "title": "Force Full", "type": "boolean"},
            },
            "title": "list_directoryArguments",
        },
    },
    {
        "name": "stat_path",
        "description": "查询单个文件或目录的精确元数据（自动跳过符号链接穿透）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"title": "Path", "type": "string"},
            },
            "required": ["path"],
            "title": "stat_pathArguments",
        },
    },
    {
        "name": "search_files",
        "description": (
            "按通配符（glob）在工作区内检索文件或目录路径（自动跳过 Reparse Point、系统元数据与用户保护禁区）。"
            "遇海量文件目录（单目录 >500 或累计 >2000）默认暂停询问，确认全量检索传 force_full=True。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {"title": "Pattern", "type": "string"},
                "subpath": {"default": ".", "title": "Subpath", "type": "string"},
                "force_full": {"default": False, "title": "Force Full", "type": "boolean"},
            },
            "required": ["pattern"],
            "title": "search_filesArguments",
        },
    },
    {
        "name": "create_directory",
        "description": "在工作区（非保护区）或 _agy_archive 内部创建目录（多级创建，已存在目录幂等返回，同名文件冲突报错），记入审计日志。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"title": "Path", "type": "string"},
            },
            "required": ["path"],
            "title": "create_directoryArguments",
        },
    },
    {
        "name": "copy_item",
        "description": "在工作区内复制文件或目录（严格防覆盖、禁止穿透符号链接、禁止操作 _agy_archive），记入审计日志。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "src": {"title": "Src", "type": "string"},
                "dst": {"title": "Dst", "type": "string"},
                "reason": {"default": "", "title": "Reason", "type": "string"},
            },
            "required": ["src", "dst"],
            "title": "copy_itemArguments",
        },
    },
    {
        "name": "move_or_rename",
        "description": "同盘原子移动或重命名（支持 Windows 纯大小写改名；允许工作区内整理及 _agy_archive 内部二次分类；严禁从 _agy_archive 移出）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "src": {"title": "Src", "type": "string"},
                "dst": {"title": "Dst", "type": "string"},
                "reason": {"default": "", "title": "Reason", "type": "string"},
            },
            "required": ["src", "dst"],
            "title": "move_or_renameArguments",
        },
    },
    {
        "name": "archive_item",
        "description": "将工作区待清理文件或目录安全移入 _agy_archive/<当前批次>/（同名冲突自动追加短后缀，单向入库不可逆移出），记入审计日志。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"title": "Path", "type": "string"},
                "archive_subdir": {"default": "", "title": "Archive Subdir", "type": "string"},
                "reason": {"default": "", "title": "Reason", "type": "string"},
            },
            "required": ["path"],
            "title": "archive_itemArguments",
        },
    },
    {
        "name": "get_audit_report",
        "description": "直接读取并解析当前批次 audit_log.jsonl，输出新建目录、复制、移动/改名、归档及拦截/异常的精确统计与流水明细。",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "title": "get_audit_reportArguments",
        },
    },
]


def _dispatch_tool_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "get_session_status":
        return ENGINE.get_session_status()
    if name == "lock_workspace":
        return ENGINE.lock_workspace(
            root_path=str(args.get("root_path", "")),
            protected_subpaths=args.get("protected_subpaths"),
            batch_label=str(args.get("batch_label", "") or ""),
        )
    if name == "add_protected_paths":
        raw_subpaths = args.get("subpaths")
        if not isinstance(raw_subpaths, list):
            return {"ok": False, "error_code": "InvalidArgumentError", "message": "subpaths 必须为字符串数组。"}
        return ENGINE.add_protected_paths([str(x) for x in raw_subpaths])
    if name == "scan_workspace_overview":
        return ENGINE.scan_workspace_overview(
            subpath=str(args.get("subpath", ".") or "."),
            max_depth=int(args.get("max_depth", 3)),
            force_full=bool(args.get("force_full", False)),
        )
    if name == "list_directory":
        return ENGINE.list_directory(
            path=str(args.get("path", ".") or "."),
            force_full=bool(args.get("force_full", False)),
        )
    if name == "stat_path":
        return ENGINE.stat_path(path=str(args.get("path", "")))
    if name == "search_files":
        return ENGINE.search_files(
            pattern=str(args.get("pattern", "")),
            subpath=str(args.get("subpath", ".") or "."),
            force_full=bool(args.get("force_full", False)),
        )
    if name == "create_directory":
        return ENGINE.create_directory(path=str(args.get("path", "")))
    if name == "copy_item":
        return ENGINE.copy_item(
            src=str(args.get("src", "")),
            dst=str(args.get("dst", "")),
            reason=str(args.get("reason", "") or ""),
        )
    if name == "move_or_rename":
        return ENGINE.move_or_rename(
            src=str(args.get("src", "")),
            dst=str(args.get("dst", "")),
            reason=str(args.get("reason", "") or ""),
        )
    if name == "archive_item":
        return ENGINE.archive_item(
            path=str(args.get("path", "")),
            archive_subdir=str(args.get("archive_subdir", "") or ""),
            reason=str(args.get("reason", "") or ""),
        )
    if name == "get_audit_report":
        return ENGINE.get_audit_report()
    raise KeyError(name)


def _handle_jsonrpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    req_id = msg.get("id")
    method = msg.get("method")

    # Notifications (no "id" present) must not receive responses
    if "id" not in msg:
        return None

    if not isinstance(method, str):
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": "Invalid JSON-RPC request: missing method"},
        }

    params = msg.get("params") or {}
    if not isinstance(params, dict):
        params = {}

    if method == "initialize":
        client_ver = str(params.get("protocolVersion") or "")
        negotiated = client_ver if client_ver in SUPPORTED_PROTOCOL_VERSIONS else "2024-11-05"
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {"listChanged": False},
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "title": SERVER_TITLE,
                    "version": SERVER_VERSION,
                    "description": SERVER_DESCRIPTION,
                },
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}

    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": []}}

    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": []}}

    if method == "tools/call":
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Missing tool name"},
            }
        raw_args = params.get("arguments") or {}
        if not isinstance(raw_args, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Tool arguments must be an object"},
            }
        try:
            payload = _dispatch_tool_call(tool_name, raw_args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": _json_text(payload)}],
                    "isError": False,
                },
            }
        except KeyError:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown tool: {tool_name}"},
            }
        except Exception as exc:
            err_payload = {
                "ok": False,
                "error_code": "InternalToolError",
                "message": f"工具执行内部异常: {exc}",
            }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": _json_text(err_payload)}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> int:
    if sys.platform != "win32":
        sys.stderr.write("AGY File Archivist 仅支持 Windows 环境。\n")
        sys.stderr.flush()
        return 1

    out = sys.stdout.buffer
    for raw_line in sys.stdin.buffer:
        line = raw_line.decode("utf-8", errors="replace").strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            out.write((json.dumps(err_resp, ensure_ascii=False) + "\n").encode("utf-8"))
            out.flush()
            continue

        if isinstance(msg, dict):
            resp = _handle_jsonrpc_message(msg)
            if resp is not None:
                out.write((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
                out.flush()
        elif isinstance(msg, list):
            responses = []
            for item in msg:
                if isinstance(item, dict):
                    r = _handle_jsonrpc_message(item)
                    if r is not None:
                        responses.append(r)
            if responses:
                out.write((json.dumps(responses, ensure_ascii=False) + "\n").encode("utf-8"))
                out.flush()

    return 0


if __name__ == "__main__":
    raise SystemExit(serve_stdio())
