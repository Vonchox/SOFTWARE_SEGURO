// Consulta de pedidos del servicio de usuarios.

// VERSIÓN VULNERABLE: devuelve el pedido sin comprobar de quién es.
export function verPedido(request, repository) {
  const id = request.params.id;
  return repository.findById(id);
}

// VERSIÓN CORREGIDA: borra la función de arriba y descomenta esta.
// export function verPedido(request, repository, policy) {
//   const id = request.params.id;
//   policy.assertOwner(request.user.id, id);
//   return repository.findForOwner(id, request.user.id);
// }
