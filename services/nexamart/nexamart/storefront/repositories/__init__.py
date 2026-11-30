"""The SECURE data-access layer of NexaMart.

Every statement here is a fixed SQL string; every value is bound as a driver parameter (``%s``). Identifiers
that cannot be parameterised (sort columns) come from allow-lists. These functions are what the shop uses by
default, in the live store and when a lab is launched in *secure* mode — they are the comparison
implementations for the code in ``nexamart.storefront.vulnerable``.

The SQL is portable across MySQL, PostgreSQL, SQLite and SQL Server: flags are 0/1 integers, pagination uses
``Database.limit()``, and timestamps are passed in from Python.
"""
