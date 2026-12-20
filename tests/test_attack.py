from dac import attack


def test_the_matrix_is_current() -> None:
    assert attack.version() == "20.1"
    assert {"stealth", "defense-impairment"} <= attack.tactics() and "defense-evasion" not in attack.tactics()
    assert attack.name_of("T1003.001") == "LSASS Memory" and attack.name_of("T9999") == "T9999"
    assert attack.tactics_of("T1055") == ["privilege-escalation", "stealth"] and attack.tactics_of("T9999") == []


def test_revoked_techniques_lead_to_their_replacement() -> None:
    assert attack.current("T1562.002") == "T1685.001"
    assert attack.current("T1070.001") == "T1685.005"
    assert attack.current("T1003.001") == "T1003.001"
    assert attack.current("T1073") == attack.current(attack.data()["revoked"]["T1073"])  # a chain of revocations
    assert attack.problem("T1003.001") is None
    assert attack.problem("T1562.001") == "T1562.001 was revoked in ATT&CK, use T1685"
