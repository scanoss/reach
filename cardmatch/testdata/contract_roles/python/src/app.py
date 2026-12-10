from acme import client, shell, text
from acme.pipe import Pipeline


def produce(state):
    return {"cmd": client.make(size=1), "title": "t"}


def consume(state):
    shell.run(state["cmd"])


def build():
    p = Pipeline(dict)
    p.stage("produce", produce)
    p.stage(consume)


def wrapped():
    shell.run(text.wrap(client.make(size=1)))


def handle(cmd):
    shell.run(cmd)


def submit():
    p = Pipeline(dict)
    p.stage(handle, client.make(size=1))
