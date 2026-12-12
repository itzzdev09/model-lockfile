"""Sample source for `modellock discover` — a mix of pinned and unpinned loads."""
from transformers import AutoModel, pipeline
from huggingface_hub import hf_hub_download

# UNPINNED: no revision — a namespace takeover would ship a new model here
m1 = AutoModel.from_pretrained("google-bert/bert-base-uncased")

# UNPINNED: a branch is mutable
m2 = AutoModel.from_pretrained("some-org/model", revision="main")

# PINNED: full commit sha
m3 = AutoModel.from_pretrained(
    "google-bert/bert-base-uncased",
    revision="86b5e0934494bd15c9632b12f734a8a67f723594",
)

# UNPINNED: file download without a revision
w = hf_hub_download(repo_id="some-org/model", filename="model.safetensors")

pipe = pipeline("text-classification", model="distilbert-base-uncased")
