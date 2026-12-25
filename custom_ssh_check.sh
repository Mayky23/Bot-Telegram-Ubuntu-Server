#!/bin/bash
#
# Lo ejecuta PAM (pam_exec) en cada conexión SSH y decide si el usuario entra.
# Salir con 0 permite el acceso; con cualquier otro valor lo deniega.

DIRECTORIO="/etc/security"
MODO_SEGURO_FILE="$DIRECTORIO/seguro.txt"
BLOQUEADOS_FILE="$DIRECTORIO/bloqueados.txt"
PENDIENTES_FILE="$DIRECTORIO/pendientes.txt"

# Comprueba si el usuario tiene una entrada "usuario:valor" en el fichero.
# Compara el texto exacto: PAM_USER lo escribe quien intenta conectarse.
en_lista() {
    local nombre
    [ -r "$1" ] || return 1
    while IFS=: read -r nombre _ || [ -n "$nombre" ]; do
        [ "$nombre" = "$PAM_USER" ] && return 0
    done < "$1"
    return 1
}

denegar() {
    printf '%s\n' \
        "****************************************************************" \
        "  $1" \
        "  $2" \
        "****************************************************************"
    exit 1
}

# root entra siempre, para no perder el control del servidor.
[ "$PAM_USER" = "root" ] && exit 0

# El modo seguro está activo si el fichero tiene contenido. Vacío no cuenta.
if [ -s "$MODO_SEGURO_FILE" ]; then
    denegar "EL SERVIDOR ESTÁ BLOQUEADO" "Contacte con el equipo de sistemas."
fi

if en_lista "$BLOQUEADOS_FILE"; then
    denegar "EL ADMINISTRADOR HA BLOQUEADO ESTA CONEXIÓN" \
        "Contacte con el equipo de sistemas para más información."
fi

if en_lista "$PENDIENTES_FILE"; then
    denegar "EL ADMINISTRADOR DEBE ACEPTAR ESTA CONEXIÓN" \
        "Espere a que la apruebe y vuelva a intentarlo."
fi

exit 0
