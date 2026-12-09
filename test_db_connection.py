from sqlalchemy import text

from database.connection import engine


def test_database_connection():
    with engine.connect() as connection:
        result = connection.execute(
            text("SELECT current_database(), current_user")
        )

        database, user = result.fetchone()

        print("Database:", database)
        print("User:", user)
        print("Connection successful!")


if __name__ == "__main__":
    test_database_connection()
