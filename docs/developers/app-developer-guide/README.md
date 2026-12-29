# App Developer Guide

A network deployed from this repository serves a post-quantum PRF to Aptos apps (`ACE.PQPRF_Aptos`): the app's view `on_ace_prf_request(label, response_enc_key, proof)` decides every request, and **its proof check must bind `response_enc_key`**, or a node that served a request can replay the proof to the other nodes with its own key and learn the output. See the root [`README.md`](../../../README.md#post-quantum-prf), [`../../auditor/protocols.md`](../../auditor/protocols.md) §7 and [`../../auditor/wire-formats.md`](../../auditor/wire-formats.md) §3.4.

Guides for the threshold-IBE and threshold-VRF flows that release-v5 networks serve are on the `release-v5` branch.
