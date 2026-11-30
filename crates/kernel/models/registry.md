# Registry correspondence

A live paid channel has zero or one contest record. The first accepted Start,
Expire or Violate writes its record. Later moves update the same slot. Agreed
and Contested remove the record when closing the edge. Mine and off-chain
statements leave its bytes alone.

The channel fixtures record the input and resulting state from
[channel.qnt](channel.qnt). The Rust replay in
[itf_channel.rs](../tests/support/itf_channel.rs) binds the abstract start to
its concrete ID, compares the record fields, serialized chunk, slot mutation
and public event, and checks the fees and every issued coin. Rejected inputs
carry their model reason and must leave every coin, edge and registry slot
unchanged. Each schedule runs in both physical side orders.

Basic and the cap-only cooperative closes in the delegation fixtures use no
registry. Their replay checks that the store contains no registry chunks.

For Start, Respond, Concede and Exit, a side whose owner and signer keys coincide must use the Owner authorization class. Open, Agreed and job authorization bind side and authority in separate consent digests.
