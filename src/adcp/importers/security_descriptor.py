"""Pure-Python parser for Windows binary nTSecurityDescriptor (Owner SID & DACL ACEs)."""

from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass

from adcp.models import EdgeType

# Active Directory Access Mask bits
ADS_RIGHT_WRITE_DAC = 0x00040000
ADS_RIGHT_WRITE_OWNER = 0x00080000
ADS_RIGHT_GENERIC_ALL = 0x10000000
ADS_RIGHT_GENERIC_WRITE = 0x40000000
ADS_RIGHT_DS_WRITE_PROP = 0x00000020
ADS_RIGHT_DS_CONTROL_ACCESS = 0x00000100
ADS_RIGHT_DS_SELF = 0x00000008

# ACE Types
ACCESS_ALLOWED_ACE_TYPE = 0x00
ACCESS_ALLOWED_OBJECT_ACE_TYPE = 0x05
INHERITED_ACE_FLAG = 0x10

# Well-known AD Rights / Schema Attribute GUIDs (lowercase canonical)
GUID_USER_FORCE_CHANGE_PASSWORD = "00299570-246d-11d0-a768-00aa006e0529"
GUID_DS_REPLICATION_GET_CHANGES = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
GUID_DS_REPLICATION_GET_CHANGES_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
GUID_WRITE_MEMBER = "bf9679c0-0de6-11d0-a285-00aa003049e2"
GUID_SELF_MEMBERSHIP = "bf9679c0-0de6-11d0-a285-00aa003049e2"
GUID_KEY_CREDENTIAL_LINK = "5b47d60f-6090-40b2-9f37-2a4de88f3063"  # gitleaks:allow (public schema GUID)
GUID_CERTIFICATE_ENROLL = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
GUID_CERTIFICATE_AUTOENROLL = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"


@dataclass(frozen=True)
class ParsedControlRight:
    trustee_sid: str
    edge_type: EdgeType
    is_inherited: bool = False


def parse_sid(data: bytes, offset: int = 0) -> tuple[str, int]:
    """Decode a binary Windows SID starting at offset. Returns (sid_str, bytes_consumed)."""
    if offset + 8 > len(data):
        raise ValueError("Truncated SID header")
    revision = data[offset]
    sub_count = data[offset + 1]
    authority = int.from_bytes(data[offset + 2 : offset + 8], "big")
    size = 8 + sub_count * 4
    if offset + size > len(data):
        raise ValueError("Truncated SID sub-authorities")
    subs = struct.unpack_from(f"<{sub_count}I", data, offset + 8)
    sid_str = f"S-{revision}-{authority}" + "".join(f"-{s}" for s in subs)
    return sid_str, size


def parse_guid_le(data: bytes, offset: int) -> str:
    """Decode a 16-byte little-endian Windows GUID."""
    return str(uuid.UUID(bytes_le=data[offset : offset + 16])).lower()


def parse_security_descriptor(raw: bytes) -> list[ParsedControlRight]:
    """Read potential grants only. Discard partial results on unsupported or malformed input."""
    if len(raw) < 20:
        return []

    revision = raw[0]
    if revision != 1:
        return []

    owner_offset, _group_offset, _sacl_offset, dacl_offset = struct.unpack_from("<4I", raw, 4)
    rights: list[ParsedControlRight] = []

    # 1. Object Owner
    if owner_offset and owner_offset < len(raw):
        try:
            owner_sid, _ = parse_sid(raw, owner_offset)
            rights.append(ParsedControlRight(trustee_sid=owner_sid, edge_type=EdgeType.OWNS, is_inherited=False))
        except ValueError:
            return []

    # 2. DACL ACEs
    if not dacl_offset or dacl_offset + 8 > len(raw):
        return []

    _acl_rev, _sbz1, _acl_size, ace_count, _sbz2 = struct.unpack_from("<BBHHH", raw, dacl_offset)
    end = dacl_offset + _acl_size
    if _acl_size < 8 or end > len(raw):
        return []
    cursor = dacl_offset + 8

    # Track replication GUIDs per trustee to detect DCSync
    rep_changes: set[str] = set()
    rep_changes_all: set[str] = set()

    for _ in range(ace_count):
        if cursor + 4 > end:
            return []
        ace_type, ace_flags, ace_size = struct.unpack_from("<BBH", raw, cursor)
        if ace_size < 4 or cursor + ace_size > end:
            return []

        if ace_flags & 0x08:  # Inherit-only entries are outside this model.
            return []
        is_inherited = bool(ace_flags & INHERITED_ACE_FLAG)

        if ace_type == ACCESS_ALLOWED_ACE_TYPE and ace_size >= 12:
            mask = struct.unpack_from("<I", raw, cursor + 4)[0]
            try:
                sid, _ = parse_sid(raw[cursor:cursor + ace_size], 8)
            except ValueError:
                return []
            rights.extend(_map_mask_to_rights(sid, mask, None, is_inherited))

        elif ace_type == ACCESS_ALLOWED_OBJECT_ACE_TYPE and ace_size >= 16:
            mask, obj_flags = struct.unpack_from("<II", raw, cursor + 4)
            pos = cursor + 12
            obj_guid: str | None = None
            if obj_flags & 0x01:
                if pos + 16 <= cursor + ace_size:
                    obj_guid = parse_guid_le(raw, pos)
                pos += 16
            if obj_flags & 0x02:
                pos += 16
            if pos + 8 <= cursor + ace_size:
                try:
                    sid, _ = parse_sid(raw[cursor:cursor + ace_size], pos - cursor)
                except ValueError:
                    return []
                if mask & ADS_RIGHT_DS_CONTROL_ACCESS:
                    if obj_guid == GUID_DS_REPLICATION_GET_CHANGES:
                        rep_changes.add(sid)
                    elif obj_guid == GUID_DS_REPLICATION_GET_CHANGES_ALL:
                        rep_changes_all.add(sid)
                rights.extend(_map_mask_to_rights(sid, mask, obj_guid, is_inherited))

            else:
                return []
        else:
            # Denied and otherwise unsupported entries require a real access check.
            return []
        cursor += ace_size

    # Emit DCSYNC for trustees holding both replication extended rights
    for sid in rep_changes & rep_changes_all:
        rights.append(ParsedControlRight(trustee_sid=sid, edge_type=EdgeType.DCSYNC, is_inherited=False))

    # Deduplicate
    return list(dict.fromkeys(rights))


def _map_mask_to_rights(
    sid: str,
    mask: int,
    obj_guid: str | None,
    is_inherited: bool,
) -> list[ParsedControlRight]:
    found: list[ParsedControlRight] = []
    if mask & ADS_RIGHT_GENERIC_ALL:
        found.append(ParsedControlRight(sid, EdgeType.GENERIC_ALL, is_inherited))
        return found  # GenericAll subsumes the rest

    if mask & ADS_RIGHT_WRITE_DAC:
        found.append(ParsedControlRight(sid, EdgeType.WRITE_DACL, is_inherited))
    if mask & ADS_RIGHT_WRITE_OWNER:
        found.append(ParsedControlRight(sid, EdgeType.WRITE_OWNER, is_inherited))
    if mask & ADS_RIGHT_GENERIC_WRITE:
        found.append(ParsedControlRight(sid, EdgeType.GENERIC_WRITE, is_inherited))

    if mask & ADS_RIGHT_DS_WRITE_PROP:
        if obj_guid is None:
            found.append(ParsedControlRight(sid, EdgeType.GENERIC_WRITE, is_inherited))
        elif obj_guid == GUID_WRITE_MEMBER:
            found.append(ParsedControlRight(sid, EdgeType.ADD_MEMBER, is_inherited))
        elif obj_guid == GUID_KEY_CREDENTIAL_LINK:
            found.append(ParsedControlRight(sid, EdgeType.WRITE_KEY_CREDENTIAL_LINK, is_inherited))

    if mask & ADS_RIGHT_DS_SELF and obj_guid in (None, GUID_SELF_MEMBERSHIP):
        found.append(ParsedControlRight(sid, EdgeType.ADD_MEMBER, is_inherited))

    if mask & ADS_RIGHT_DS_CONTROL_ACCESS:
        if obj_guid is None:
            found.append(ParsedControlRight(sid, EdgeType.ALL_EXTENDED_RIGHTS, is_inherited))
        elif obj_guid == GUID_USER_FORCE_CHANGE_PASSWORD:
            found.append(ParsedControlRight(sid, EdgeType.FORCE_CHANGE_PASSWORD, is_inherited))
        elif obj_guid in (GUID_CERTIFICATE_ENROLL, GUID_CERTIFICATE_AUTOENROLL):
            found.append(ParsedControlRight(sid, EdgeType.ENROLLS_IN, is_inherited))

    return found
