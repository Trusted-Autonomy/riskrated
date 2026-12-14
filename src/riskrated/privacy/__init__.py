"""Personal-data (privacy) checks on top of the data map, one common setup for every regime.

Design: the checks are written once, over regime-neutral *concepts* (`concepts.py`: legal basis,
retention, processor agreement, transfer, assessment, data subject rights, ...). A *regime profile*
(`regimes/<id>.yaml`, data only) says which concepts a given law has, under which clause, with which
parameters. GDPR is the first profile. Another law is another YAML file, not new check code.

Everything here is a rule over facts a person declared in the data map's `privacy:` section. It
cannot know whether a declaration is true, and a clean result is never a compliance determination.
"""
