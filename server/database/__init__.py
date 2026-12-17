from server.database.connection import engine
from server.database.base import Base

from server.database.models.agent import Agent


def create_tables():

    Base.metadata.create_all(bind=engine)