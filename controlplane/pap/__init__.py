"""PAP (Policy Administration Point): each tenant's Cedar policies.

``store`` keeps them in SQLite, ``cedar`` validates them against the
gateway's schema, and ``api`` serves them under ``/v1/tenants/{tenantId}/policies``.
"""
