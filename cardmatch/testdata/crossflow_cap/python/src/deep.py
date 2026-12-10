from acme import client


def g1():
    return client.fetch()


def g2():
    return g1()


def g3():
    return g2()


def g4():
    return g3()


def g5():
    return g4()


def g6():
    return g5()


def g7():
    return g6()


def g8():
    return g7()


def g9():
    return g8()
