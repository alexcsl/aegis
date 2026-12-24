# aegis python sdk

Python SDK for the [Aegis](https://github.com/alexcsl/aegis) AI agent safety proxy.

```bash
pip install "aegis-ai-observable @ git+https://github.com/alexcsl/aegis#subdirectory=sdk/python"
```

The SDK is not on PyPI yet. **Do not install `aegis-sdk` from PyPI.** That name belongs to an unrelated project.

## Quick start

```python
from aegis import AsyncAegis, DeniedError

aegis = AsyncAegis(agent_id="my-agent")  # reads AEGIS_API_KEY from env

@aegis.wrap
async def delete_file(path: str) -> None:
    os.remove(path)

# or wrap inline
safe_search = aegis.wrap(search_fn, name="search_web")
results = await safe_search(query="hello")
```

For sync contexts (LangChain tools, scripts):

```python
from aegis import Aegis

aegis = Aegis(agent_id="my-agent")

@aegis.wrap
def delete_file(path: str) -> None:
    os.remove(path)
```

Report the expected cost and tokens so budget policies apply:

```python
ask = aegis.wrap(ask_model, cost_usd=0.02, token_count=lambda args: len(args["prompt"]) // 4)
```

`fail_open=True` runs the tool when no connection to the core can be opened. Any later failure still blocks the call.

See the [full docs](https://github.com/alexcsl/aegis) for DEFER, MODIFY, and framework integrations.
