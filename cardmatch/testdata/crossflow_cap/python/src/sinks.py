from acme import shell

from chain import f8, f9
from deep import g9
from other import other


def eight_hops():
    shell.run(f8())


def nine_hops():
    shell.run(f9())


def fixed():
    return "ls"


def no_source():
    shell.run(fixed())


def mixed():
    shell.run(f9() + other())


def deep_no_source():
    shell.run(g9())


def two_cuts(text):
    shell.run(g9() + text)


def pass_chain():
    two_cuts(f9())
