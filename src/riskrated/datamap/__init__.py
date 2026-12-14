"""Data classification map, AI-vendor register and the checks over them (provisional v1).

An aid for auditors, never a compliance claim. This package answers two narrow questions about
a target:

* is what the project *declares* about its data and its outside processors internally
  consistent (`check.py`), and
* does the Python source contain a use of an outside AI processor the declaration does not
  cover (`egress.py`)?

What a declaration says about the law (which class a field is, whether an NDA allows outside
processing) is a human decision recorded with a reference; this package checks the record.
"""
