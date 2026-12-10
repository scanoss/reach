import builtins

from acme import client


def ask():
    return client.ask("q")


def bare():
    eval(ask())


def held(ns):
    ns.eval(ask())


def qualified():
    builtins.eval(ask())


def other():
    exec(ask())
