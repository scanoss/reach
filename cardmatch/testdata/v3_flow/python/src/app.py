import json
from acme import client, shell


def ask():
    return client.make(size=1)


def run(cmd):
    shell.run(cmd)


def main():
    run(ask())


def parsed():
    run(json.loads(ask()))
