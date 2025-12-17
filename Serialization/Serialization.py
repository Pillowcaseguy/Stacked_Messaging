class Student:
    def __init__(self, id, name, address, age, phone, email):
        self.id = id
        self.name = name
        self.address = address
        self.age = age
        self.phone = phone
        self.email = email

    def to_dict(self):
        return {"id": self.id, "name": self.name, "address": self.address, "age": self.age, "phone": self.phone, "email": self.email}

    def __repr__(self):
        return str(self.to_dict())