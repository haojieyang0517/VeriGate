"""Sample stateful class with a real multi-step invariant bug (for `vericheck stateful`).

Single deposit/withdraw calls are safe, but `deposit(10) -> withdraw(10) -> reverse_last_deposit()`
drives `self.balance < 0`!
"""


class BankAccount:
    def __init__(self) -> None:
        self.balance: int = 0
        self.deposits: list[int] = []

    def deposit(self, amount: int) -> None:
        if amount <= 0:
            return
        self.balance += amount
        self.deposits.append(amount)

    def withdraw(self, amount: int) -> None:
        if amount <= 0 or amount > self.balance:
            return
        self.balance -= amount

    def reverse_last_deposit(self) -> None:
        # Classic multi-step bug: reverses a deposit even after funds were already withdrawn!
        if not self.deposits:
            return
        last_dep = self.deposits.pop()
        self.balance -= last_dep
