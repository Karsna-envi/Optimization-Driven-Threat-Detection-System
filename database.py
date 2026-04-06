from pymongo import MongoClient
import random
# ---------- CONNECT ----------
client = MongoClient("mongodb+srv://admin:admin123@cluster1.1anm5q8.mongodb.net/?appName=Cluster1")

db = client["secure_data"]
collection = db["users"]

# ---------- INSERT SAMPLE DATA ----------
def insert_sample_data():
    sample_data = [
        {"name":"Rahul Sharma","phone":"9876543210","aadhaar":"111122223333","pan":"AAA1111A","bank":"1111222233334444","balance":20000},
        {"name":"Priya Verma","phone":"9123456789","aadhaar":"222233334444","pan":"BBB2222B","bank":"2222333344445555","balance":50000},
        {"name":"Amit Patel","phone":"9988776655","aadhaar":"333344445555","pan":"CCC3333C","bank":"3333444455556666","balance":70000},
        {"name":"Neha Reddy","phone":"9090909090","aadhaar":"444455556666","pan":"DDD4444D","bank":"4444555566667777","balance":15000},
        {"name":"Arjun Singh","phone":"9871234567","aadhaar":"555566667777","pan":"EEE5555E","bank":"5555666677778888","balance":30000},
        {"name":"Sneha Iyer","phone":"9123098765","aadhaar":"666677778888","pan":"FFF6666F","bank":"6666777788889999","balance":90000},
        {"name":"Karan Mehta","phone":"9988123456","aadhaar":"777788889999","pan":"GGG7777G","bank":"7777888899990000","balance":12000},
        {"name":"Ananya Das","phone":"9876501234","aadhaar":"888899990000","pan":"HHH8888H","bank":"8888999900001111","balance":45000},
        {"name":"Vikram Nair","phone":"9012345678","aadhaar":"999900001111","pan":"III9999I","bank":"9999000011112222","balance":60000},
        {"name":"Meera Joshi","phone":"9123450000","aadhaar":"000011112222","pan":"JJJ0000J","bank":"0000111122223333","balance":80000}
    ]

    if collection.count_documents({}) == 0:
        collection.insert_many(sample_data)

# ---------- FETCH ----------
def get_user_data():
    users = list(collection.find({}, {"_id": 0}))  # remove _id for clean UI

    if len(users) == 0:
        return {"name": "No Data"}

    return random.choice(users)