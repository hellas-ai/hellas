SELECT profile FROM paid_chain
WHERE chain IN (SELECT chain FROM paid_setup WHERE side = ?)
