import json

from acme import shell

from app import sinks
from app.sinks import Runner, run_first, run_param
from app.source import Maker, ask, hop3


def local():
    cmd = ask()
    shell.run(cmd)


def inline():
    shell.run(ask())


def chain():
    shell.run(hop3())


def parameter():
    run_param(ask())


def method():
    Runner().run(ask())


def method_result():
    shell.run(Maker().make())


def in_dict():
    d = {"cmd": ask(), "n": 1}
    shell.run(d["cmd"])


def concat():
    shell.run("echo " + ask())


def stored():
    cmds = []
    cmds.append(ask())
    shell.run(cmds)


def converted():
    shell.run(str(ask()))


def parsed():
    shell.run(json.loads(ask()))


def constant():
    shell.run("ls")


def other_key():
    d = {"cmd": ask(), "arg": "x"}
    shell.run(d["arg"])


def other_position():
    run_first("ls", ask())


def other_keyword():
    run_first(other=ask(), cmd="ls")


def alias():
    go = run_param
    go(ask())


def by_name():
    getattr(sinks, "run_param")(ask())
