from acme import client, shell


def make_sized():
    return client.make(size=1)


def make_plain():
    return client.make(color="red")


def ask_q():
    return client.ask("q")


def fetch():
    return client.fetch("x")


def run_all():
    shell.run(make_sized())
    shell.run(make_plain())
    shell.run(ask_q())
    shell.run(fetch())
