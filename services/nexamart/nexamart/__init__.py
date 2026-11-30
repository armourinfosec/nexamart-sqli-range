"""NexaMart SQLi Range.

A deliberately vulnerable, locally isolated SQL injection training platform.

Packages
--------
nexamart.db          engine adapters, schema, deterministic seed data
nexamart.labs        lab catalogue, provisioning, validation runtime, training state
nexamart.storefront  the NexaMart business application (secure + vulnerable data access)
nexamart.academy     the separate training dashboard
nexamart.oast        the local out-of-band interaction collaborator
"""

__version__ = "1.0.0"
