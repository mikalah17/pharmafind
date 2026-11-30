# PharmaFind

Flask + MySQL web app for finding which pharmacies have a medicine in stock, with a map view of each pharmacy.

## Requirements

- Python 3.10 or newer
- MySQL Server
- Git

## Setup

1. Clone the repo and open a terminal in the project folder.

2. Create and activate a virtual environment:

   ```
   py -m venv venv
   venv\Scripts\activate
   ```

3. Install the dependencies:

   ```
   pip install -r requirements.txt
   ```

4. Create the database and import the schema:

   ```
   mysql -u root -p -e "CREATE DATABASE pharmafind;"
   mysql -u root -p pharmafind < schema.sql
   ```

5. Create a file named `.env` in the project folder and paste in the values you were sent. Do not commit this file or share it publicly.

6. Create an admin account:

   ```
   py create_admin.py
   ```

7. Run the app:

   ```
   py app.py
   ```

8. Open http://127.0.0.1:5000 in your browser.

## Admin login

Go to http://127.0.0.1:5000/admin/login and log in with the username and password you created in step 6.

## Troubleshooting

- **`mysql` is not recognized:** add the MySQL `bin` folder to your PATH, or run the commands from MySQL Command Line Client.
- **Cannot connect to the database:** make sure MySQL is running and the database values in `.env` match your MySQL username, password and port.
- **Map tiles do not load:** check that the map key in `.env` is set correctly.
- **`py` is not recognized (macOS/Linux):** use `python3` instead, and activate the environment with `source venv/bin/activate`.