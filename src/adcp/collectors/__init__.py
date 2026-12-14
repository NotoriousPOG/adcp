"""Read-only Active Directory collectors for defensive security auditing."""

from adcp.collectors.ldap_collector import collect_from_ldap

__all__ = ["collect_from_ldap"]
