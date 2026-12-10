from acme import client


def f1():
    return client.make(size=1)


def f2():
    return f1()


def f3():
    return f2()


def f4():
    return f3()


def f5():
    return f4()


def f6():
    return f5()


def f7():
    return f6()


def f8():
    return f7()


def f9():
    return f8()
