"""Verrous consultatifs PostgreSQL partagés par les écrivains.

Le writer de lots et l'effacement d'un sujet prennent le même verrou : un
effacement concurrent ne peut pas laisser passer un lot dont le texte chaud
serait encore en clair, et inversement.
"""

CUSTODY_LOCK = 748926522
AUDIT_LOCK = 748926523
