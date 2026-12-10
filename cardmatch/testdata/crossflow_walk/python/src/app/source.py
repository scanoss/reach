from acme import client


def ask():
    return client.make(size=1)


def hop1():
    return ask()


def hop2():
    return hop1()


def hop3():
    return hop2()


class Maker:
    def make(self):
        return ask()
