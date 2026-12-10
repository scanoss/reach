from acme import shell


def run_param(cmd):
    shell.run(cmd)


def run_first(cmd, other):
    shell.run(cmd)


class Runner:
    def run(self, cmd):
        shell.run(cmd)


def never(cmd):
    shell.run(cmd)
