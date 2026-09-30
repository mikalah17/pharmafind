# PharmaFind

Flask + MySQL app for finding which pharmacies have a medicine in stock.

## Setup
1. Install Python 3.10+ and MySQL.
2. Clone the repo and open a terminal in the folder.
3. Create a virtual environment:
   py -m venv venv
   venv\Scripts\activate
4. Install dependencies:
   pip install -r requirements.txt
5. Create the database and import the schema:
   mysql -u root -p -e "CREATE DATABASE pharmafind;"
   mysql -u root -p pharmafind < pharmafind_schema.sql
6. Copy `.env.example` to `.env` and fill in your own values.
7. Create an admin account:
   py create_admin.py
8. Run the app:
   py app.py
9. Open http://127.0.0.1:5000