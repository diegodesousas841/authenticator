package domain

// EffectiveForUser calcula as permissões de um token de authorization_code:
// as dos papéis do usuário, limitadas ao pedido e ao que o client pode usar
// (veja ADR 0006). Um client nunca recebe mais do que lhe foi permitido, mesmo
// que o usuário tenha mais. Sem pedido, vale o conjunto padrão do client.
func EffectiveForUser(held, requested, defaults, allowed Permissions) Permissions {
	return intersect(intersect(held, wanted(requested, defaults)), allowed)
}

// EffectiveForClient calcula as permissões de um token de client_credentials:
// as dos papéis do client, limitadas ao pedido. Sem pedido, vale o conjunto
// padrão do client.
func EffectiveForClient(held, requested, defaults Permissions) Permissions {
	return intersect(held, wanted(requested, defaults))
}

func wanted(requested, defaults Permissions) Permissions {
	if len(requested) == 0 {
		return defaults
	}
	return requested
}

func intersect(a, b Permissions) Permissions {
	out := make(Permissions, 0, min(len(a), len(b)))
	for _, permission := range a {
		if b.Has(permission) {
			out = append(out, permission)
		}
	}
	return out
}

// HeldPermissions junta o que os papéis concedem na API, sem repetição.
func HeldPermissions(roles []Role, api APIID) Permissions {
	var held Permissions
	for _, role := range roles {
		for _, permission := range role.Permissions.ForAPI(api) {
			if !held.Has(permission) {
				held = append(held, permission)
			}
		}
	}
	held.sort()
	return held
}
