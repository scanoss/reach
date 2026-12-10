import json
from acme import shell
from ask import ask


def run(cmd):
    shell.run(cmd)


def main():
    run(ask())


def parsed():
    run(json.loads(ask()))
