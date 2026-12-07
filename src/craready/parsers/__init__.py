"""Parsers turn dependency files into components. They never touch the network or disk."""


class ParseError(Exception):
    """The input file is broken as a whole and cannot be parsed at all (see decision D2)."""
