"""Request models."""
from pydantic import BaseModel, Field


class AnalyzeIn(BaseModel):
    text: str = Field(min_length=1)
    type: str = "Message"


class IncidentIn(BaseModel):
    text: str = Field(min_length=1)


class ChatIn(BaseModel):
    message: str = Field(min_length=1)


class EmailIn(BaseModel):
    email: str = Field(min_length=3, max_length=254)


class UrlIn(BaseModel):
    url: str = Field(min_length=4, max_length=2048)
