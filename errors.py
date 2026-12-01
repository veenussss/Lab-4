"""Safe, user-facing application failures (never include secret values)."""


class ClientError(Exception):
    def __init__(self, category: str, message: str):
        super().__init__(message)
        self.category = category
        self.message = message
