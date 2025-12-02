import pytest
from sqlalchemy.exc import IntegrityError
from project import app, db
from project.books.models import Book


@pytest.fixture
def app_context():
    with app.app_context():
        db.create_all()
        yield
        db.session.rollback()
        db.drop_all()


# ------------------------
# 1. TESTY POPRAWNYCH DANYCH
# ------------------------
@pytest.mark.parametrize(
    "name,author,year,book_type",
    [
        ("Lalka", "Boleslaw Prus", 1890, "Powiesc"),
        ("Krzyzacy", "Henryk Sienkiewicz", 1900, "Historyczna"),
    ],
)
def test_valid_books(app_context, name, author, year, book_type):
    book = Book(name, author, year, book_type)
    db.session.add(book)
    db.session.commit()

    stored = Book.query.first()
    assert stored.name == name
    assert stored.author == author


# ------------------------
# 2. TESTY NIEPOPRAWNYCH DANYCH
# ------------------------
@pytest.mark.parametrize(
    "name,author,year,book_type",
    [
        ("", "Boleslaw Prus", 1890, "Powiesc"),   # pusty string
        ("Lalka", None, 1890, "Powiesc"),         # brak autora
    ],
)
def test_invalid_books(app_context, name, author, year, book_type):
    book = Book(name, author, year, book_type)
    db.session.add(book)

    with pytest.raises(Exception):
        db.session.commit()


# ------------------------
# 3. TESTY SQL INJECTION
# ------------------------
@pytest.mark.parametrize(
    "field,value",
    [
        ("name", "'; DROP TABLE books; --"),
        ("author", "'); DELETE FROM books; --"),
    ],
)
def test_sql_injection(app_context, field, value):
    kwargs = {
        "name": "Tytul",
        "author": "Autor",
        "year_published": 2025,
        "book_type": "TBO"
    }
    kwargs[field] = value

    book = Book(**kwargs)
    db.session.add(book)

    db.session.commit()

    stored = Book.query.filter_by(**{field: value}).first()
    assert stored is not None
    assert getattr(stored, field) == value


# ------------------------
# 4. TESTY XSS INJECTION
# ------------------------
@pytest.mark.parametrize(
    "field,value",
    [
        ("author", "<script>alert('XSS')</script>"),
        ("name", "<img src=x onerror=alert(1)>"),
    ],
)
def test_xss_injection(app_context, field, value):
    kwargs = {
        "name": "Test ksiazki",
        "author": "Autor",
        "year_published": 2025,
        "book_type": "Test"
    }
    kwargs[field] = value

    book = Book(**kwargs)
    db.session.add(book)

    db.session.commit()

    stored = Book.query.filter_by(**{field: value}).first()
    assert stored is not None


# ------------------------
# 5. TESTY EKSTREMALNE
# ------------------------
@pytest.mark.parametrize(
    "name,author,year",
    [
        ("X" * 5000, "Autor", 2020),   # bardzo długa nazwa
        ("Nazwa", "Y" * 5000, 99999),  # ekstremalny rok
    ],
)
def test_extreme_data(app_context, name, author, year):
    book = Book(name, author, year, "Test")
    db.session.add(book)

    db.session.commit()

    stored = Book.query.first()
    assert stored is not None
