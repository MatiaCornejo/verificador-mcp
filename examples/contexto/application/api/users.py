import django
class Account:
    def save(self, password):
        return hashlib.sha256(password.encode()).digest()
