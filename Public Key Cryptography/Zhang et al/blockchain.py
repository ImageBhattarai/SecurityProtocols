# blockchain.py


class Blockchain:
    def __init__(self):

        self.ledger = []

    def create_record(self, record: dict):
        """
        Step 5:
        Store {IDi, PKi, TIDi} on ledger
        """
        self.ledger.append(record)

    def get_all_records(self):
        return self.ledger