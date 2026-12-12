import {
  getAuthToken,
  getCurrentUser,
  isAuthenticated,
  loginUser,
  logoutUser,
  registerUser,
} from './api';

export const authService = {
  register: registerUser,
  login: loginUser,
  logout: logoutUser,
  getCurrentUser,
  isAuthenticated,
  getToken: getAuthToken,
};
