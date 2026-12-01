"""Root command tree and subgroup definitions for ``chameleonultra``."""

from chameleonultra.cli.parser import CLITree

root = CLITree(root=True)

hw = root.subgroup("hw", "Hardware-related commands")
hw_slot = hw.subgroup("slot", "Emulation slots commands")
hw_settings = hw.subgroup("settings", "Chameleon settings commands")

hf = root.subgroup("hf", "High Frequency commands")
hf_14a = hf.subgroup("14a", "ISO14443-a commands")
hf_mf = hf.subgroup("mf", "MIFARE Classic commands")
hf_mfu = hf.subgroup("mfu", "MIFARE Ultralight / NTAG commands")
hf_des = hf.subgroup("des", "MIFARE DESFire commands")
hf_seos = hf.subgroup("seos", "SEOS commands")

lf = root.subgroup("lf", "Low Frequency commands")
lf_em = lf.subgroup("em", "EM commands")
lf_em_4x05 = lf_em.subgroup("4x05", "EM4x05/EM4x69 commands")
lf_em_410x = lf_em.subgroup("410x", "EM410x commands")
lf_hid = lf.subgroup("hid", "HID commands")
lf_hid_prox = lf_hid.subgroup("prox", "HID Prox commands")
lf_ioprox = lf.subgroup("ioprox", "ioProx commands")
lf_pac = lf.subgroup("pac", "PAC/Stanley commands")
lf_viking = lf.subgroup("viking", "Viking commands")
lf_jablotron = lf.subgroup("jablotron", "Jablotron commands")
lf_generic = lf.subgroup("generic", "Generic commands")
lf_idteck = lf.subgroup("idteck", "IDTECK commands")
lf_pyramid = lf.subgroup("pyramid", "Farpointe/Pyramid commands")

data = root.subgroup("data", "Data analysis and visualization commands")
emv = root.subgroup("emv", "EMV contactless payment card commands")
